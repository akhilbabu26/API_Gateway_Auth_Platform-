package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	riskmw "risk/internal/middleware"
	"risk/internal/service"

	"github.com/google/uuid"
)

func TestMetricsEndpoint_RecordsEvaluationWithoutTenantLabel(t *testing.T) {
	secret := "handler-test-service-secret-32-chars-min"
	tenantID := uuid.New()

	devRepo := newStubDeviceRepo()
	devSvc := service.NewDeviceService(devRepo, "handler-test-pepper-32-chars-min")
	telRepo := newStubTelemetryRepo()
	telSvc := service.NewTelemetryService(devSvc, telRepo)
	ruleRepo := newStubRuleRepo()
	polRepo := newStubPolicyRepo()
	riskRepo := newStubRiskRepo()
	riskSvc := service.NewRiskService(devSvc, telSvc, ruleRepo, polRepo, riskRepo)
	metrics := riskmw.NewMetrics()

	r := NewRouter(RouterConfig{
		Health:             NewHealthHandler(stubPinger{}, stubPinger{}, "test", false),
		Risk:               NewRiskHandler(riskSvc, metrics),
		Metrics:            metrics,
		ServiceAuth:        riskmw.NewServiceAuthenticator(secret),
		MaxConcurrentEvals: 10,
		EvalTimeout:        250 * time.Millisecond,
	})
	tok := mintGatewayToken(t, secret, tenantID)

	evalBody := []byte(`{"route":"/v1/auth/login","http_method":"POST","telemetry":{"fingerprint_seed":"fp_metrics_1","os_family":"Android"}}`)
	evalReq := httptest.NewRequest(http.MethodPost, "/v1/risk/evaluate", bytes.NewReader(evalBody))
	evalReq.Header.Set("X-Tenant-ID", tenantID.String())
	evalReq.Header.Set("X-Service-Auth", "Bearer "+tok)
	evalRec := httptest.NewRecorder()
	r.ServeHTTP(evalRec, evalReq)
	if evalRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on evaluate, got %d", evalRec.Code)
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	r.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", mRec.Code)
	}
	body := mRec.Body.String()
	if !strings.Contains(body, "risk_http_requests_total") || !strings.Contains(body, "risk_decisions_total") {
		t.Fatalf("expected Prometheus metrics in /metrics output, got:\n%s", body)
	}
	if strings.Contains(body, tenantID.String()) {
		t.Fatalf("metrics output must not contain tenant_id label to avoid high cardinality")
	}
}
