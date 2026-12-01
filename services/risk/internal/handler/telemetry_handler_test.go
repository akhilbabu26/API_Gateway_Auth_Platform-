package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	platformerrs "platform/errors"
	riskmw "risk/internal/middleware"
	"risk/internal/model"
	"risk/internal/service"

	"github.com/google/uuid"
)

type stubTelemetryRepo struct {
	events []model.TelemetryEvent
	byIdem map[string]*model.TelemetryEvent
}

func newStubTelemetryRepo() *stubTelemetryRepo {
	return &stubTelemetryRepo{byIdem: make(map[string]*model.TelemetryEvent)}
}

func (s *stubTelemetryRepo) InsertTelemetryEvent(_ context.Context, ev model.TelemetryEvent) (*model.TelemetryEvent, bool, error) {
	if ev.IdempotencyKey != "" {
		k := ev.TenantID.String() + ":" + ev.IdempotencyKey
		if existing, ok := s.byIdem[k]; ok {
			return existing, true, nil
		}
		ev.EventID = uuid.New()
		ev.ReceivedAt = time.Now().UTC()
		s.events = append(s.events, ev)
		stored := ev
		s.byIdem[k] = &stored
		return &stored, false, nil
	}
	ev.EventID = uuid.New()
	ev.ReceivedAt = time.Now().UTC()
	s.events = append(s.events, ev)
	stored := ev
	return &stored, false, nil
}

func (s *stubTelemetryRepo) GetLatestTelemetryForDevice(_ context.Context, tenantID, deviceID uuid.UUID) (*model.TelemetryEvent, error) {
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].TenantID == tenantID && s.events[i].DeviceID == deviceID {
			ev := s.events[i]
			return &ev, nil
		}
	}
	return nil, platformerrs.ErrNotFound
}

func (s *stubTelemetryRepo) CountRecentTelemetryForDevice(_ context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error) {
	count := 0
	for _, ev := range s.events {
		if ev.TenantID == tenantID && ev.DeviceID == deviceID && !ev.ReceivedAt.Before(since) {
			count++
		}
	}
	return count, nil
}

func (s *stubTelemetryRepo) CountDistinctUsersOnDevice(_ context.Context, _ uuid.UUID, _ uuid.UUID, _ time.Time) (int, error) {
	return 0, nil
}

func TestTelemetryEndpoint(t *testing.T) {
	secret := "handler-test-service-secret-32-chars-min"
	tenantID := uuid.New()

	devRepo := newStubDeviceRepo()
	devSvc := service.NewDeviceService(devRepo, "handler-test-pepper-32-chars-min")
	telRepo := newStubTelemetryRepo()
	telSvc := service.NewTelemetryService(devSvc, telRepo)

	r := NewRouter(RouterConfig{
		Health:             NewHealthHandler(stubPinger{}, stubPinger{}, "test", false),
		Device:             NewDeviceHandler(devSvc),
		Telemetry:          NewTelemetryHandler(telSvc),
		ServiceAuth:        riskmw.NewServiceAuthenticator(secret),
		MaxConcurrentEvals: 10,
		EvalTimeout:        250 * time.Millisecond,
	})

	tok := mintGatewayToken(t, secret, tenantID)

	t.Run("rejects client_ip or score in JSON body", func(t *testing.T) {
		badBody := []byte(`{"client_ip":"1.2.3.4","telemetry":{"fingerprint_seed":"fp1"}}`)
		req := httptest.NewRequest(http.MethodPost, "/v1/telemetry", bytes.NewReader(badBody))
		req.Header.Set("X-Tenant-ID", tenantID.String())
		req.Header.Set("X-Service-Auth", "Bearer "+tok)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 when unknown field client_ip supplied, got %d", rec.Code)
		}
	})

	t.Run("ingests telemetry with X-Forwarded-For and idempotency", func(t *testing.T) {
		body := []byte(`{"telemetry":{"fingerprint_seed":"fp_tel_1","os_family":"Android","is_emulator":true}}`)

		req1 := httptest.NewRequest(http.MethodPost, "/v1/telemetry", bytes.NewReader(body))
		req1.Header.Set("X-Tenant-ID", tenantID.String())
		req1.Header.Set("X-Service-Auth", "Bearer "+tok)
		req1.Header.Set("X-Forwarded-For", "203.0.113.42, 10.0.0.1")
		req1.Header.Set("Idempotency-Key", "tel-idem-1")
		rec1 := httptest.NewRecorder()
		r.ServeHTTP(rec1, req1)

		if rec1.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec1.Code, rec1.Body.String())
		}
		var resp1 service.IngestTelemetryResult
		if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp1.Event.ClientIP == nil || resp1.Event.ClientIP.String() != "203.0.113.42" {
			t.Errorf("expected trusted client_ip 203.0.113.42, got %v", resp1.Event.ClientIP)
		}

		// Replay
		req2 := httptest.NewRequest(http.MethodPost, "/v1/telemetry", bytes.NewReader(body))
		req2.Header.Set("X-Tenant-ID", tenantID.String())
		req2.Header.Set("X-Service-Auth", "Bearer "+tok)
		req2.Header.Set("Idempotency-Key", "tel-idem-1")
		rec2 := httptest.NewRecorder()
		r.ServeHTTP(rec2, req2)

		if rec2.Code != http.StatusOK || rec2.Header().Get("X-Idempotent-Replay") != "true" {
			t.Fatalf("expected 200 with X-Idempotent-Replay: true, got %d (header=%q)", rec2.Code, rec2.Header().Get("X-Idempotent-Replay"))
		}
	})
}
