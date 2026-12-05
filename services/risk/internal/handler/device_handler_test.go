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

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type stubDeviceRepo struct {
	devices map[uuid.UUID]*model.Device
	byFP    map[string]*model.Device
}

func newStubDeviceRepo() *stubDeviceRepo {
	return &stubDeviceRepo{
		devices: make(map[uuid.UUID]*model.Device),
		byFP:    make(map[string]*model.Device),
	}
}

func (s *stubDeviceRepo) GetDeviceByID(_ context.Context, tenantID, deviceID uuid.UUID) (*model.Device, error) {
	d, ok := s.devices[deviceID]
	if !ok || d.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	return d, nil
}

func (s *stubDeviceRepo) GetDeviceByFingerprint(_ context.Context, tenantID uuid.UUID, fpHash string) (*model.Device, error) {
	d, ok := s.byFP[tenantID.String()+":"+fpHash]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	return d, nil
}

func (s *stubDeviceRepo) UpsertDevice(_ context.Context, tenantID uuid.UUID, userID *uuid.UUID, fpHash, osFamily, osVersion, browserFamily, deviceModel string) (*model.Device, error) {
	key := tenantID.String() + ":" + fpHash
	if existing, ok := s.byFP[key]; ok {
		return existing, nil
	}
	now := time.Now().UTC()
	d := &model.Device{
		DeviceID:              uuid.New(),
		TenantID:              tenantID,
		UserID:                userID,
		ClientFingerprintHash: fpHash,
		OSFamily:              osFamily,
		OSVersion:             osVersion,
		BrowserFamily:         browserFamily,
		DeviceModel:           deviceModel,
		Status:                model.DeviceStatusActive,
		LatestRiskTier:        model.RiskTierLow,
		FirstSeenAt:           now,
		LastSeenAt:            now,
	}
	s.devices[d.DeviceID] = d
	s.byFP[key] = d
	return d, nil
}

func mintGatewayToken(t *testing.T, secret string, tenantID uuid.UUID) string {
	t.Helper()
	claims := riskmw.ServiceClaims{
		TenantID: tenantID.String(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "api-gateway",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestDeviceEndpoints(t *testing.T) {
	secret := "handler-test-service-secret-32-chars-min"
	tenantID := uuid.New()
	otherTenant := uuid.New()

	repo := newStubDeviceRepo()
	svc := service.NewDeviceService(repo, "handler-test-pepper-32-chars-min")
	r := NewRouter(RouterConfig{
		Health:             NewHealthHandler(stubPinger{}, stubPinger{}, "test", false),
		Device:             NewDeviceHandler(svc),
		ServiceAuth:        riskmw.NewServiceAuthenticator(secret),
		MaxConcurrentEvals: 10,
		EvalTimeout:        250 * time.Millisecond,
	})

	tok := mintGatewayToken(t, secret, tenantID)

	// 1. Register device
	body := []byte(`{"fingerprint_seed":"fp_seed_abc","os_family":"Android","device_model":"Pixel 8"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/register", bytes.NewReader(body))
	req.Header.Set("X-Tenant-ID", tenantID.String())
	req.Header.Set("X-Service-Auth", "Bearer "+tok)
	code, _, respBody := mustTestRequest(t, r, req)

	if code != http.StatusOK {
		t.Fatalf("expected 200 on register, got %d: %s", code, string(respBody))
	}

	var regResp service.RegisterDeviceResult
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	if regResp.Device == nil || regResp.Device.DeviceID == uuid.Nil {
		t.Fatalf("expected valid device_id in response")
	}

	// 2. Get registered device
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/devices/"+regResp.Device.DeviceID.String(), nil)
	reqGet.Header.Set("X-Tenant-ID", tenantID.String())
	reqGet.Header.Set("X-Service-Auth", "Bearer "+tok)
	getCode, _, _ := mustTestRequest(t, r, reqGet)

	if getCode != http.StatusOK {
		t.Fatalf("expected 200 on get device, got %d", getCode)
	}

	// 3. Cross-tenant GET returns 404
	otherTok := mintGatewayToken(t, secret, otherTenant)
	reqCross := httptest.NewRequest(http.MethodGet, "/v1/devices/"+regResp.Device.DeviceID.String(), nil)
	reqCross.Header.Set("X-Tenant-ID", otherTenant.String())
	reqCross.Header.Set("X-Service-Auth", "Bearer "+otherTok)
	crossCode, _, _ := mustTestRequest(t, r, reqCross)

	if crossCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant device lookup, got %d", crossCode)
	}

	// 4. Invalid deviceId path param returns 400
	reqBadID := httptest.NewRequest(http.MethodGet, "/v1/devices/not-a-uuid", nil)
	reqBadID.Header.Set("X-Tenant-ID", tenantID.String())
	reqBadID.Header.Set("X-Service-Auth", "Bearer "+tok)
	badCode, _, _ := mustTestRequest(t, r, reqBadID)
	if badCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid deviceId, got %d", badCode)
	}
}
