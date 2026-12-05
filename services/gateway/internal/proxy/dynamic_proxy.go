package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"gateway/internal/auth"
	gwmiddleware "gateway/internal/middleware"
	"gateway/internal/routing"
	"io"
	"net"
	"net/http"
	"net/url"
	"platform/circuitbreaker"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

const maxAllowedRetries = 3

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

var spoofableIdentityHeaders = []string{
	"X-Tenant-ID",
	"X-User-ID",
	"X-User-Email",
	"X-User-Roles",
	"X-API-Key-ID",
	"X-API-Key-Name",
	"X-Device-ID",
	"X-Risk-Tier",
	"X-Service-Auth",
}

type headerPolicy struct {
	AddHeaders    map[string]string `json:"add_headers"`
	RemoveHeaders []string          `json:"remove_headers"`
}

// DynamicProxyOption customizes DynamicProxy (e.g. injecting test transports).
type DynamicProxyOption func(*DynamicProxy)

func WithPublicTransport(rt http.RoundTripper) DynamicProxyOption {
	return func(p *DynamicProxy) { p.publicTransport = rt }
}

func WithTrustedTransport(rt http.RoundTripper) DynamicProxyOption {
	return func(p *DynamicProxy) { p.trustedTransport = rt }
}

func WithHealthChecker(hc *HealthChecker) DynamicProxyOption {
	return func(p *DynamicProxy) { p.healthChecker = hc }
}

// DynamicProxy forwards authenticated dynamic routes to selected upstream targets with
// SSRF protection, load balancing, per-upstream circuit breakers, timeouts, and safe retries.
type DynamicProxy struct {
	cbManager        *circuitbreaker.Manager
	publicTransport  http.RoundTripper
	trustedTransport http.RoundTripper
	selector         *TargetSelector
	healthChecker    *HealthChecker
	defaultTimeout   time.Duration
}

func NewDynamicProxy(cbManager *circuitbreaker.Manager, defaultTimeout time.Duration, opts ...DynamicProxyOption) *DynamicProxy {
	if defaultTimeout <= 0 {
		defaultTimeout = 15 * time.Second
	}
	p := &DynamicProxy{
		cbManager:        cbManager,
		publicTransport:  NewSSRFSafeTransport(defaultTimeout),
		trustedTransport: NewDefaultTransport(defaultTimeout),
		selector:         NewTargetSelector(),
		defaultTimeout:   defaultTimeout,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// FiberHandler adapts DynamicProxy to a Fiber handler while preserving Fiber request IDs.
func (p *DynamicProxy) FiberHandler() fiber.Handler {
	return AdaptHTTPHandler(p)
}

func (p *DynamicProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc, ok := routing.RouteFromContext(r.Context())
	if !ok || rc.Snapshot == nil || rc.Match == nil || rc.Match.Route == nil {
		writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "Missing matched route context.")
		return
	}

	route := rc.Match.Route
	upstream, found := findActiveUpstream(rc.Snapshot.Upstreams, route.UpstreamID)
	if !found {
		writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "Configured upstream is missing or inactive.")
		return
	}

	activeTargets := ActiveTargets(upstream.UpstreamID, rc.Snapshot.Targets)
	if len(activeTargets) == 0 {
		writeJSONError(w, http.StatusServiceUnavailable, "Service Unavailable", "No active upstream targets available.")
		return
	}

	eligibleTargets := FilterHealthyTargets(activeTargets, p.healthChecker)
	if len(eligibleTargets) == 0 {
		writeJSONError(w, http.StatusServiceUnavailable, "Service Unavailable", "All upstream targets are currently unhealthy.")
		return
	}

	timeout := p.resolveTimeout(route, upstream)
	reqCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	baseTransport := p.publicTransport
	if upstream.IsInternalTrusted {
		baseTransport = p.trustedTransport
	}

	rt := baseTransport
	if p.cbManager != nil {
		cbCfg := circuitbreaker.Config{
			FailureThreshold: upstream.CBFailureThreshold,
			Cooldown:         time.Duration(upstream.CBCooldownMS) * time.Millisecond,
			HalfOpenMaxCalls: upstream.CBHalfOpenMaxCalls,
		}
		breaker, err := p.cbManager.GetOrCreate(upstream.UpstreamID.String(), cbCfg)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "Invalid upstream circuit breaker configuration.")
			return
		}
		rt = circuitbreaker.NewRoundTripper(breaker, circuitbreaker.DefaultClassifier{}, baseTransport)
	}

	attempts := 1
	if isIdempotentMethod(r.Method) && upstream.MaxRetries > 0 {
		retries := upstream.MaxRetries
		if retries > maxAllowedRetries {
			retries = maxAllowedRetries
		}
		attempts += retries
	}

	var lastResp *http.Response
	var lastErr error

	for attempt := 0; attempt < attempts; attempt++ {
		target, ok := p.selector.SelectTarget(upstream, eligibleTargets, attempt)
		if !ok {
			writeJSONError(w, http.StatusServiceUnavailable, "Service Unavailable", "No upstream target selected.")
			return
		}

		targetURL, err := url.Parse(target.TargetURL)
		if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
			lastErr = errors.New("invalid upstream target url")
			continue
		}
		if targetURL.Scheme != "http" && targetURL.Scheme != "https" {
			lastErr = errors.New("unsupported upstream scheme")
			continue
		}

		outReq := p.buildOutboundRequest(reqCtx, r, rc, targetURL)
		resp, err := rt.RoundTrip(outReq)
		if err != nil {
			lastErr = err
			// Do not retry SSRF blocks, open circuit breakers, or client cancellations.
			if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, circuitbreaker.ErrCircuitOpen) || errors.Is(reqCtx.Err(), context.Canceled) {
				break
			}
			continue
		}

		if shouldRetryStatus(resp.StatusCode) && attempt < attempts-1 {
			_ = resp.Body.Close()
			lastErr = nil
			lastResp = resp
			continue
		}

		lastResp = resp
		lastErr = nil
		break
	}

	if lastErr != nil {
		p.writeProxyError(w, reqCtx, lastErr)
		return
	}
	if lastResp == nil {
		writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "Upstream request failed.")
		return
	}
	defer lastResp.Body.Close()

	copyResponseHeaders(w.Header(), lastResp.Header)
	if reqID := requestIDFromContext(r.Context()); reqID != "" {
		w.Header().Set("X-Request-Id", reqID)
	}
	w.WriteHeader(lastResp.StatusCode)
	_, _ = io.Copy(w, lastResp.Body)
}

func (p *DynamicProxy) resolveTimeout(route *routing.Route, upstream routing.Upstream) time.Duration {
	if route.TimeoutOverrideMS != nil && *route.TimeoutOverrideMS > 0 {
		return time.Duration(*route.TimeoutOverrideMS) * time.Millisecond
	}
	if upstream.TimeoutMS > 0 {
		return time.Duration(upstream.TimeoutMS) * time.Millisecond
	}
	return p.defaultTimeout
}

func (p *DynamicProxy) buildOutboundRequest(ctx context.Context, r *http.Request, rc *routing.RouteContext, targetURL *url.URL) *http.Request {
	outReq := r.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = targetURL.Scheme
	outReq.URL.Host = targetURL.Host
	outReq.Host = targetURL.Host

	rewritten := applyPathRewrite(rc.Match.EffectivePath, rc.Match.Route.StripPrefix, rc.Match.Route.RewritePath, rc.Match.PathParams)
	outReq.URL.Path = joinURLPath(targetURL.Path, rewritten)
	outReq.URL.RawPath = ""
	outReq.URL.RawQuery = r.URL.RawQuery

	stripHopByHopHeaders(outReq.Header)
	for _, h := range spoofableIdentityHeaders {
		outReq.Header.Del(h)
	}

	outReq.Header.Set("X-Tenant-ID", rc.TenantID.String())
	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		outReq.Header.Set("X-User-ID", claims.UserID.String())
		outReq.Header.Set("X-User-Email", claims.Email)
		outReq.Header.Set("X-User-Roles", strings.Join(claims.Roles, ","))
	}
	if apiKey, ok := auth.APIKeyFromContext(r.Context()); ok {
		outReq.Header.Set("X-API-Key-ID", apiKey.APIKeyID.String())
		outReq.Header.Set("X-API-Key-Name", apiKey.Name)
	}
	if ra, ok := gwmiddleware.RiskAssessmentFromContext(r.Context()); ok {
		if ra.DeviceID != "" {
			outReq.Header.Set("X-Device-ID", ra.DeviceID)
		}
		if ra.RiskTier != "" {
			outReq.Header.Set("X-Risk-Tier", ra.RiskTier)
		}
	}
	if reqID := requestIDFromContext(r.Context()); reqID != "" {
		outReq.Header.Set("X-Request-Id", reqID)
	}

	if clientIP, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && clientIP != "" {
		if prior := outReq.Header.Get("X-Forwarded-For"); prior != "" {
			outReq.Header.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			outReq.Header.Set("X-Forwarded-For", clientIP)
		}
	}
	if r.Host != "" {
		outReq.Header.Set("X-Forwarded-Host", r.Host)
	}
	if r.TLS != nil {
		outReq.Header.Set("X-Forwarded-Proto", "https")
	} else {
		outReq.Header.Set("X-Forwarded-Proto", "http")
	}

	applyHeaderPolicy(outReq.Header, rc.Match.Route.HeaderPolicyJSON)
	return outReq
}

func (p *DynamicProxy) writeProxyError(w http.ResponseWriter, ctx context.Context, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	if errors.Is(err, ErrSSRFBlocked) {
		writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "Upstream destination blocked by SSRF policy.")
		return
	}
	if errors.Is(err, circuitbreaker.ErrCircuitOpen) {
		writeJSONError(w, http.StatusServiceUnavailable, "Service Unavailable", "The upstream service circuit breaker is open.")
		return
	}
	if isTimeoutError(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		writeJSONError(w, http.StatusGatewayTimeout, "Gateway Timeout", "The upstream service did not respond in time.")
		return
	}
	writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "The upstream service is temporarily unavailable.")
}

func findActiveUpstream(upstreams []routing.Upstream, id uuid.UUID) (routing.Upstream, bool) {
	for _, u := range upstreams {
		if u.UpstreamID == id && u.IsActive {
			return u, true
		}
	}
	return routing.Upstream{}, false
}

func isIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func shouldRetryStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

func applyPathRewrite(effectivePath, stripPrefix, rewritePath string, params map[string]string) string {
	if strings.TrimSpace(rewritePath) != "" {
		out := rewritePath
		for k, v := range params {
			out = strings.ReplaceAll(out, "{"+k+"}", v)
		}
		if !strings.HasPrefix(out, "/") {
			out = "/" + out
		}
		return out
	}

	out := effectivePath
	if stripPrefix != "" && strings.HasPrefix(out, stripPrefix) {
		out = strings.TrimPrefix(out, stripPrefix)
	}
	if out == "" {
		return "/"
	}
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

func joinURLPath(basePath, reqPath string) string {
	b := strings.TrimRight(basePath, "/")
	if b == "" {
		return reqPath
	}
	if !strings.HasPrefix(reqPath, "/") {
		return b + "/" + reqPath
	}
	return b + reqPath
}

func stripHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, field := range strings.Split(conn, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	stripHopByHopHeaders(dst)
}

func applyHeaderPolicy(h http.Header, raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var pol headerPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return
	}
	for _, rm := range pol.RemoveHeaders {
		if k := strings.TrimSpace(rm); k != "" {
			h.Del(k)
		}
	}
	for k, v := range pol.AddHeaders {
		if key := strings.TrimSpace(k); key != "" {
			h.Set(key, v)
		}
	}
}
