package proxy

import (
	"context"
	"errors"
	"gateway/internal/routing"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// HealthCheckConfig configures periodic active upstream health probing.
type HealthCheckConfig struct {
	Interval       time.Duration
	Timeout        time.Duration
	MaxConcurrency int
}

// SnapshotSource returns currently known tenant snapshots whose active targets should be probed.
type SnapshotSource func() []*routing.TenantSnapshot

type probeSpec struct {
	upstreamID        uuid.UUID
	targetID          uuid.UUID
	targetURL         string
	healthCheckPath   string
	isInternalTrusted bool
}

// HealthChecker periodically probes active upstream targets using Upstream.HealthCheckPath
// and tracks per-target health independently from circuit-breaker state.
type HealthChecker struct {
	cfg           HealthCheckConfig
	source        SnapshotSource
	publicClient  *http.Client
	trustedClient *http.Client

	mu        sync.RWMutex
	unhealthy map[uuid.UUID]bool
	inFlight  map[uuid.UUID]struct{}

	sem    chan struct{}
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewHealthChecker constructs a HealthChecker that reuses NewSSRFSafeTransport for untrusted upstreams
// and never follows redirects.
func NewHealthChecker(cfg HealthCheckConfig, source SnapshotSource) *HealthChecker {
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 16
	}

	noRedirect := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &HealthChecker{
		cfg:    cfg,
		source: source,
		publicClient: &http.Client{
			Transport:     NewSSRFSafeTransport(cfg.Timeout),
			Timeout:       cfg.Timeout,
			CheckRedirect: noRedirect,
		},
		trustedClient: &http.Client{
			Transport:     NewDefaultTransport(cfg.Timeout),
			Timeout:       cfg.Timeout,
			CheckRedirect: noRedirect,
		},
		unhealthy: make(map[uuid.UUID]bool),
		inFlight:  make(map[uuid.UUID]struct{}),
		sem:       make(chan struct{}, cfg.MaxConcurrency),
	}
}

// Start begins the background health-check loop until ctx is canceled or Stop is called.
func (hc *HealthChecker) Start(ctx context.Context) {
	hc.mu.Lock()
	if hc.cancel != nil {
		hc.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	hc.cancel = cancel
	hc.mu.Unlock()

	hc.wg.Add(1)
	go func() {
		defer hc.wg.Done()
		ticker := time.NewTicker(hc.cfg.Interval)
		defer ticker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				hc.RunOnce(runCtx)
			}
		}
	}()
}

// Stop cancels the background health checker and waits for all probe goroutines to exit.
func (hc *HealthChecker) Stop() {
	hc.mu.Lock()
	cancel := hc.cancel
	hc.cancel = nil
	hc.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	hc.wg.Wait()
}

// IsHealthy reports whether targetID is currently considered healthy.
// Targets not yet probed or without a HealthCheckPath default to healthy.
func (hc *HealthChecker) IsHealthy(targetID uuid.UUID) bool {
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	return !hc.unhealthy[targetID]
}

// RunOnce executes a single bounded-concurrency health-check pass across all active targets.
func (hc *HealthChecker) RunOnce(ctx context.Context) {
	if hc.source == nil {
		return
	}
	specs := collectProbeSpecs(hc.source())
	if len(specs) == 0 {
		return
	}

	var passWG sync.WaitGroup
	for _, spec := range specs {
		if ctx.Err() != nil {
			break
		}
		if !hc.tryAcquireInFlight(spec.targetID) {
			continue
		}

		// Acquire concurrency slot without blocking past context cancellation.
		select {
		case hc.sem <- struct{}{}:
		case <-ctx.Done():
			hc.releaseInFlight(spec.targetID)
			passWG.Wait()
			return
		}

		passWG.Add(1)
		hc.wg.Add(1)
		go func(s probeSpec) {
			defer passWG.Done()
			defer hc.wg.Done()
			defer func() { <-hc.sem }()
			defer hc.releaseInFlight(s.targetID)

			healthy := hc.probeTarget(ctx, s)
			hc.setHealth(s.targetID, s.upstreamID, healthy)
		}(spec)
	}
	passWG.Wait()
}

func (hc *HealthChecker) tryAcquireInFlight(targetID uuid.UUID) bool {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if _, busy := hc.inFlight[targetID]; busy {
		return false
	}
	hc.inFlight[targetID] = struct{}{}
	return true
}

func (hc *HealthChecker) releaseInFlight(targetID uuid.UUID) {
	hc.mu.Lock()
	delete(hc.inFlight, targetID)
	hc.mu.Unlock()
}

func (hc *HealthChecker) setHealth(targetID, upstreamID uuid.UUID, healthy bool) {
	hc.mu.Lock()
	prevUnhealthy := hc.unhealthy[targetID]
	if healthy {
		delete(hc.unhealthy, targetID)
	} else {
		hc.unhealthy[targetID] = true
	}
	hc.mu.Unlock()

	if prevUnhealthy && healthy {
		slog.Info("upstream target recovered", "upstream_id", upstreamID, "target_id", targetID)
	} else if !prevUnhealthy && !healthy {
		slog.Warn("upstream target marked unhealthy", "upstream_id", upstreamID, "target_id", targetID)
	}
}

func (hc *HealthChecker) probeTarget(ctx context.Context, spec probeSpec) bool {
	probeURL, err := buildValidatedProbeURL(spec.targetURL, spec.healthCheckPath)
	if err != nil {
		return false
	}

	reqCtx, cancel := context.WithTimeout(ctx, hc.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return false
	}

	client := hc.publicClient
	if spec.isInternalTrusted {
		client = hc.trustedClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	// Redirects (3xx) and 4xx/5xx are treated as unhealthy; do not follow redirects.
	return resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
}

func buildValidatedProbeURL(rawTargetURL, rawHealthPath string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawTargetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("invalid target URL")
	}
	if u.User != nil {
		return "", errors.New("credentials in target URL are forbidden")
	}

	cleanPath, err := sanitizeHealthCheckPath(rawHealthPath)
	if err != nil {
		return "", err
	}

	u.Path = joinURLPath(u.Path, cleanPath)
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func sanitizeHealthCheckPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return "", errors.New("invalid health check path")
	}
	if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "?#\r\n") {
		return "", errors.New("unsafe health check path")
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		return "", errors.New("invalid cleaned health check path")
	}
	return cleaned, nil
}

func collectProbeSpecs(snaps []*routing.TenantSnapshot) []probeSpec {
	seen := make(map[uuid.UUID]struct{})
	var specs []probeSpec

	for _, snap := range snaps {
		if snap == nil {
			continue
		}
		upMap := make(map[uuid.UUID]routing.Upstream, len(snap.Upstreams))
		for _, u := range snap.Upstreams {
			if u.IsActive && strings.TrimSpace(u.HealthCheckPath) != "" {
				upMap[u.UpstreamID] = u
			}
		}
		for _, t := range snap.Targets {
			if !t.IsActive || strings.TrimSpace(t.TargetURL) == "" {
				continue
			}
			u, ok := upMap[t.UpstreamID]
			if !ok {
				continue
			}
			if _, dup := seen[t.TargetID]; dup {
				continue
			}
			seen[t.TargetID] = struct{}{}
			specs = append(specs, probeSpec{
				upstreamID:        u.UpstreamID,
				targetID:          t.TargetID,
				targetURL:         t.TargetURL,
				healthCheckPath:   u.HealthCheckPath,
				isInternalTrusted: u.IsInternalTrusted,
			})
		}
	}
	return specs
}
