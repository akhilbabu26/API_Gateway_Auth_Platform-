package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"gateway/internal/auth"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"platform/circuitbreaker"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/gofiber/fiber/v2/middleware/requestid"
)

type requestIDCtxKey struct{}

// ContextWithRequestID attaches a Gateway request ID to a standard Go context.
func ContextWithRequestID(ctx context.Context, reqID string) context.Context {
	return context.WithValue(ctx, requestIDCtxKey{}, reqID)
}

func requestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if reqID, ok := ctx.Value(requestIDCtxKey{}).(string); ok {
		return reqID
	}
	return ""
}

// AdaptHTTPHandler wraps an http.Handler for Fiber while preserving c.UserContext() and X-Request-Id.
func AdaptHTTPHandler(h http.Handler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		ctx := c.UserContext()
		reqID, _ := c.Locals(requestid.ConfigDefault.ContextKey).(string)
		if reqID == "" {
			reqID = c.GetRespHeader("X-Request-Id")
		}
		if reqID != "" {
			ctx = ContextWithRequestID(ctx, reqID)
		}

		req, err := adaptor.ConvertRequest(c, false)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).SendString(err.Error())
		}
		req = req.WithContext(ctx)

		rw := &fiberResponseWriter{header: make(http.Header)}
		h.ServeHTTP(rw, req)

		for k, vals := range rw.header {
			for i, v := range vals {
				if i == 0 {
					c.Set(k, v)
				} else {
					c.Append(k, v)
				}
			}
		}
		if rw.statusCode == 0 {
			rw.statusCode = http.StatusOK
		}
		return c.Status(rw.statusCode).Send(rw.body.Bytes())
	}
}

type fiberResponseWriter struct {
	header     http.Header
	body       bytes.Buffer
	statusCode int
}

func (w *fiberResponseWriter) Header() http.Header { return w.header }
func (w *fiberResponseWriter) WriteHeader(code int) {
	if w.statusCode == 0 {
		w.statusCode = code
	}
}
func (w *fiberResponseWriter) Write(p []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	return w.body.Write(p)
}

// ErrorResponse represents a standardized JSON error structure returned by the Gateway proxy.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

// ProxyConfig holds options for constructing a ReverseProxy instance.
type ProxyConfig struct {
	// TargetURL is the upstream base URL (e.g. http://localhost:8081).
	TargetURL *url.URL

	// PathPrefixToStrip is an optional prefix stripped from incoming URL path before forwarding.
	// For example, if PathPrefixToStrip is "/api/v1", then "/api/v1/auth/login" becomes "/auth/login".
	PathPrefixToStrip string

	// Transport is the HTTP transport used to execute the upstream request.
	// If nil, NewDefaultTransport() is used.
	Transport http.RoundTripper

	// ResponseHeaderTimeout is the maximum duration to wait for an upstream response header.
	ResponseHeaderTimeout time.Duration

	// PreserveClientTenantHeader preserves incoming X-Tenant-ID on unauthenticated requests
	// (e.g., public /auth/* endpoints that require tenant disambiguation before login).
	// When authenticated JWT claims are present in context, claims.TenantID always overrides it.
	PreserveClientTenantHeader bool
}

// NewDefaultTransport returns an http.Transport configured with production-ready connection
// pooling, keep-alive, and network timeouts.
func NewDefaultTransport(responseHeaderTimeout time.Duration) *http.Transport {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 15 * time.Second
	}

	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// NewReverseProxy creates an httputil.ReverseProxy configured using the modern Rewrite API.
func NewReverseProxy(cfg ProxyConfig) (*httputil.ReverseProxy, error) {
	if cfg.TargetURL == nil {
		return nil, errors.New("target URL must not be nil")
	}

	transport := cfg.Transport
	if transport == nil {
		transport = NewDefaultTransport(cfg.ResponseHeaderTimeout)
	}

	stripPrefix := cfg.PathPrefixToStrip
	target := cfg.TargetURL

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// 1. Rewrites Out.URL to point to target scheme and host
			pr.SetURL(target)

			// 2. Adjust path if prefix stripping is configured
			if stripPrefix != "" {
				inPath := pr.In.URL.Path
				if strings.HasPrefix(inPath, stripPrefix) {
					trimmed := strings.TrimPrefix(inPath, stripPrefix)
					if !strings.HasPrefix(trimmed, "/") && trimmed != "" {
						trimmed = "/" + trimmed
					} else if trimmed == "" {
						trimmed = "/"
					}
					pr.Out.URL.Path = trimmed
					// Also adjust RawPath if present to keep encoded characters intact
					if pr.In.URL.RawPath != "" && strings.HasPrefix(pr.In.URL.RawPath, stripPrefix) {
						rawTrimmed := strings.TrimPrefix(pr.In.URL.RawPath, stripPrefix)
						if !strings.HasPrefix(rawTrimmed, "/") && rawTrimmed != "" {
							rawTrimmed = "/" + rawTrimmed
						}
						pr.Out.URL.RawPath = rawTrimmed
					}
				}
			}

			// 3. Set standard X-Forwarded-* headers safely without trusting spoofed client values
			pr.SetXForwarded()

			// 4. Ensure Gateway's X-Request-Id is propagated upstream for correlation
			if reqID := requestIDFromContext(pr.In.Context()); reqID != "" {
				pr.Out.Header.Set("X-Request-Id", reqID)
			} else if incomingID := pr.In.Header.Get("X-Request-Id"); incomingID != "" {
				pr.Out.Header.Set("X-Request-Id", incomingID)
			}

			// 5. Sanitize client-supplied downstream identity headers to prevent spoofing
			pr.Out.Header.Del("X-User-ID")
			if !cfg.PreserveClientTenantHeader {
				pr.Out.Header.Del("X-Tenant-ID")
			}
			pr.Out.Header.Del("X-User-Email")
			pr.Out.Header.Del("X-User-Roles")

			// 6. Inject trusted downstream identity headers if request was authenticated
			if claims, ok := auth.ClaimsFromContext(pr.In.Context()); ok {
				pr.Out.Header.Set("X-User-ID", claims.UserID.String())
				pr.Out.Header.Set("X-Tenant-ID", claims.TenantID.String())
				pr.Out.Header.Set("X-User-Email", claims.Email)
				pr.Out.Header.Set("X-User-Roles", strings.Join(claims.Roles, ","))
			}
		},
		Transport: transport,
		ModifyResponse: func(res *http.Response) error {
			// Guarantee that the Gateway's RequestID remains the final X-Request-Id
			// even if the upstream returned a different or empty X-Request-Id header.
			if reqID := requestIDFromContext(res.Request.Context()); reqID != "" {
				res.Header.Set("X-Request-Id", reqID)
			}
			return nil
		},
		ErrorHandler: customErrorHandler,
	}

	return rp, nil
}

// customErrorHandler intercepts network and upstream errors, writing standardized JSON responses.
func customErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	// If the client canceled the context (or its deadline passed), do not write response
	// headers or attempt further body writes as the client has disconnected.
	if errors.Is(r.Context().Err(), context.Canceled) {
		return
	}

	// 1. Circuit Breaker OPEN or HALF-OPEN capacity exhausted: HTTP 503 Service Unavailable
	if errors.Is(err, circuitbreaker.ErrCircuitOpen) {
		writeJSONError(w, http.StatusServiceUnavailable, "Service Unavailable", "The upstream service circuit breaker is open.")
		return
	}

	// 2. Genuine upstream timeout: HTTP 504 Gateway Timeout
	if isTimeoutError(err) {
		writeJSONError(w, http.StatusGatewayTimeout, "Gateway Timeout", "The upstream service timed out responding to the request.")
		return
	}

	// 3. Connection refused, DNS failure, or other network transport failure: HTTP 502 Bad Gateway
	writeJSONError(w, http.StatusBadGateway, "Bad Gateway", "The upstream service is currently unavailable.")
}

// isTimeoutError inspects an error to determine if it is a genuine network or deadline timeout.
// It relies strictly on standard Go error inspection without fragile string matching.
func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	return false
}

func writeJSONError(w http.ResponseWriter, status int, errTitle, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{
		Error:   errTitle,
		Message: message,
	})
}
