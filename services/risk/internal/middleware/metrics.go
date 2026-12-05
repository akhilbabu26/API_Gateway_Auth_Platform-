package middleware

import (
	"net/http"
	"strconv"
	"time"

	"risk/internal/model"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds Prometheus collectors for the Device Risk Engine.
// Notice tenant_id is intentionally omitted from labels to prevent unbounded cardinality.
type Metrics struct {
	registry       *prometheus.Registry
	httpRequests   *prometheus.CounterVec
	evalDuration   prometheus.Histogram
	decisionsTotal *prometheus.CounterVec
	rulesTriggered *prometheus.CounterVec
	degradedEvals  prometheus.Counter
}

// NewMetrics creates and registers Prometheus metrics on an isolated registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	httpReqs := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "risk_http_requests_total",
		Help: "Total HTTP requests processed by the Device Risk Engine.",
	}, []string{"method", "route", "status"})

	evalDur := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "risk_evaluation_duration_seconds",
		Help:    "Latency distribution of risk evaluations.",
		Buckets: []float64{0.002, 0.005, 0.01, 0.015, 0.025, 0.05, 0.1, 0.25},
	})

	decisions := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "risk_decisions_total",
		Help: "Total risk decisions issued by action and risk tier.",
	}, []string{"action", "risk_tier"})

	rules := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "risk_rules_triggered_total",
		Help: "Total number of times each risk rule code triggered.",
	}, []string{"rule_code"})

	degraded := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "risk_degraded_evaluations_total",
		Help: "Total evaluations executed while Redis cache was degraded.",
	})

	reg.MustRegister(httpReqs, evalDur, decisions, rules, degraded)

	return &Metrics{
		registry:       reg,
		httpRequests:   httpReqs,
		evalDuration:   evalDur,
		decisionsTotal: decisions,
		rulesTriggered: rules,
		degradedEvals:  degraded,
	}
}

// Handler returns the Prometheus /metrics HTTP handler.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// FiberHandler returns the Prometheus /metrics handler adapted for Fiber.
func (m *Metrics) FiberHandler() fiber.Handler {
	return adaptor.HTTPHandler(m.Handler())
}

// HTTPMiddleware records HTTP request counts using Fiber route patterns.
func (m *Metrics) HTTPMiddleware(c *fiber.Ctx) error {
	err := c.Next()

	routePattern := c.Path()
	if route := c.Route(); route != nil && route.Path != "" {
		routePattern = route.Path
	}
	status := c.Response().StatusCode()
	if status == 0 {
		status = fiber.StatusOK
	}
	m.httpRequests.WithLabelValues(c.Method(), routePattern, strconv.Itoa(status)).Inc()
	return err
}

// RecordEvaluation records domain-level evaluation latency, decisions, and triggered rules.
func (m *Metrics) RecordEvaluation(resp *model.EvaluationResponse, duration time.Duration) {
	if m == nil || resp == nil {
		return
	}
	m.evalDuration.Observe(duration.Seconds())
	m.decisionsTotal.WithLabelValues(string(resp.Decision.Action), string(resp.Assessment.RiskTier)).Inc()
	for _, tr := range resp.Assessment.TriggeredRules {
		m.rulesTriggered.WithLabelValues(tr.Code).Inc()
	}
	if resp.DegradedMode {
		m.degradedEvals.Inc()
	}
}
