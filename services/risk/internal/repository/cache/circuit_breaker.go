package cache

import (
	"sync"
	"time"
)

const (
	defaultFailureThresh   = 3
	defaultCircuitResetTTL = 15 * time.Second
)

type cbState int

const (
	cbClosed cbState = iota
	cbOpen
	cbHalfOpen
)

// CircuitBreaker protects request latency when Redis is slow or unreachable.
type CircuitBreaker struct {
	mu               sync.Mutex
	state            cbState
	failures         int
	failureThreshold int
	resetTimeout     time.Duration
	openedAt         time.Time
	nowFn            func() time.Time
}

// NewCircuitBreaker creates a CircuitBreaker.
func NewCircuitBreaker(failureThreshold int, resetTimeout time.Duration) *CircuitBreaker {
	if failureThreshold <= 0 {
		failureThreshold = defaultFailureThresh
	}
	if resetTimeout <= 0 {
		resetTimeout = defaultCircuitResetTTL
	}
	return &CircuitBreaker{
		state:            cbClosed,
		failureThreshold: failureThreshold,
		resetTimeout:     resetTimeout,
		nowFn:            func() time.Time { return time.Now().UTC() },
	}
}

// Allow reports whether a Redis call should be attempted.
func (cb *CircuitBreaker) Allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	switch cb.state {
	case cbClosed:
		return true
	case cbOpen:
		if cb.nowFn().Sub(cb.openedAt) >= cb.resetTimeout {
			cb.state = cbHalfOpen
			return true
		}
		return false
	case cbHalfOpen:
		return true
	default:
		return false
	}
}

// RecordSuccess resets the circuit breaker to Closed.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
	cb.state = cbClosed
}

// RecordFailure increments failure count and opens the circuit when threshold is reached.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures++
	if cb.state == cbHalfOpen || cb.failures >= cb.failureThreshold {
		cb.state = cbOpen
		cb.openedAt = cb.nowFn()
	}
}

// IsOpen reports whether the circuit is currently open.
func (cb *CircuitBreaker) IsOpen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state == cbOpen && cb.nowFn().Sub(cb.openedAt) >= cb.resetTimeout {
		return false
	}
	return cb.state == cbOpen
}
