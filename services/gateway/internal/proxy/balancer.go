package proxy

import (
	"gateway/internal/routing"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
)

// TargetSelector selects active upstream targets using round_robin or weighted_round_robin.
type TargetSelector struct {
	mu       sync.Mutex
	counters map[uuid.UUID]*atomic.Uint64
}

func NewTargetSelector() *TargetSelector {
	return &TargetSelector{
		counters: make(map[uuid.UUID]*atomic.Uint64),
	}
}

func (s *TargetSelector) counterFor(upstreamID uuid.UUID) *atomic.Uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.counters[upstreamID]
	if !ok {
		c = &atomic.Uint64{}
		s.counters[upstreamID] = c
	}
	return c
}

// ActiveTargets returns active targets belonging to upstreamID.
func ActiveTargets(upstreamID uuid.UUID, targets []routing.UpstreamTarget) []routing.UpstreamTarget {
	out := make([]routing.UpstreamTarget, 0, len(targets))
	for _, t := range targets {
		if t.IsActive && t.UpstreamID == upstreamID && strings.TrimSpace(t.TargetURL) != "" {
			out = append(out, t)
		}
	}
	return out
}

// FilterHealthyTargets excludes targets marked unhealthy by hc while keeping circuit-breaker state separate.
func FilterHealthyTargets(active []routing.UpstreamTarget, hc *HealthChecker) []routing.UpstreamTarget {
	if hc == nil {
		return active
	}
	out := make([]routing.UpstreamTarget, 0, len(active))
	for _, t := range active {
		if hc.IsHealthy(t.TargetID) {
			out = append(out, t)
		}
	}
	return out
}

// SelectTarget chooses the next target for an upstream according to its load-balancing strategy.
func (s *TargetSelector) SelectTarget(upstream routing.Upstream, active []routing.UpstreamTarget, attempt int) (routing.UpstreamTarget, bool) {
	if len(active) == 0 {
		return routing.UpstreamTarget{}, false
	}
	if len(active) == 1 {
		return active[0], true
	}

	idx := s.counterFor(upstream.UpstreamID).Add(1) - 1
	strategy := strings.ToLower(strings.TrimSpace(upstream.LBStrategy))

	if strategy == "weighted_round_robin" || strategy == "weighted" {
		if attempt == 0 {
			var totalWeight uint64
			for _, t := range active {
				w := t.Weight
				if w < 1 {
					w = 1
				}
				totalWeight += uint64(w)
			}
			slot := idx % totalWeight
			var acc uint64
			for _, t := range active {
				w := t.Weight
				if w < 1 {
					w = 1
				}
				acc += uint64(w)
				if slot < acc {
					return t, true
				}
			}
		}
	}

	pos := idx % uint64(len(active))
	return active[pos], true
}
