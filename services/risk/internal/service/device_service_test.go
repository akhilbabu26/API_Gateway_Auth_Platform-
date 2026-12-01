package service

import (
	"context"
	"errors"
	"testing"
	"time"

	platformerrs "platform/errors"
	"risk/internal/model"

	"github.com/google/uuid"
)

type memDeviceRepo struct {
	devices map[uuid.UUID]*model.Device
	byFP    map[string]*model.Device
}

func newMemDeviceRepo() *memDeviceRepo {
	return &memDeviceRepo{
		devices: make(map[uuid.UUID]*model.Device),
		byFP:    make(map[string]*model.Device),
	}
}

func (m *memDeviceRepo) GetDeviceByID(_ context.Context, tenantID, deviceID uuid.UUID) (*model.Device, error) {
	d, ok := m.devices[deviceID]
	if !ok || d.TenantID != tenantID {
		return nil, platformerrs.ErrNotFound
	}
	return d, nil
}

func (m *memDeviceRepo) GetDeviceByFingerprint(_ context.Context, tenantID uuid.UUID, fpHash string) (*model.Device, error) {
	d, ok := m.byFP[tenantID.String()+":"+fpHash]
	if !ok {
		return nil, platformerrs.ErrNotFound
	}
	return d, nil
}

func (m *memDeviceRepo) UpsertDevice(
	_ context.Context,
	tenantID uuid.UUID,
	userID *uuid.UUID,
	fpHash, osFamily, osVersion, browserFamily, deviceModel string,
) (*model.Device, error) {
	key := tenantID.String() + ":" + fpHash
	now := time.Now().UTC()
	if existing, ok := m.byFP[key]; ok {
		existing.LastSeenAt = now
		if osFamily != "" {
			existing.OSFamily = osFamily
		}
		return existing, nil
	}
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
	m.devices[d.DeviceID] = d
	m.byFP[key] = d
	return d, nil
}

func TestDeviceService_TenantScopedFingerprintAndMismatch(t *testing.T) {
	repo := newMemDeviceRepo()
	svc := NewDeviceService(repo, "super-secret-pepper-32-chars-minimum")

	tenantA := uuid.New()
	tenantB := uuid.New()

	hashA := svc.ComputeFingerprintHash(tenantA, "seed-123")
	hashB := svc.ComputeFingerprintHash(tenantB, "seed-123")
	if hashA == hashB {
		t.Fatal("expected identical seed across different tenants to produce distinct HMAC hashes")
	}

	// Register device under tenant A
	res1, err := svc.RegisterDevice(context.Background(), tenantA, RegisterDeviceInput{
		FingerprintSeed: "seed-123",
		OSFamily:        "Android",
		DeviceModel:     "Pixel 8",
	})
	if err != nil {
		t.Fatalf("RegisterDevice failed: %v", err)
	}
	if res1.IdentityMismatch {
		t.Error("expected no mismatch on initial registration")
	}

	// Cross-tenant lookup must return ErrNotFound
	if _, err := svc.GetDevice(context.Background(), tenantB, res1.Device.DeviceID); !errors.Is(err, platformerrs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant lookup, got %v", err)
	}

	// Supplying tenantA's device_id with a different fingerprint seed flags mismatch
	res2, err := svc.RegisterDevice(context.Background(), tenantA, RegisterDeviceInput{
		DeviceID:        &res1.Device.DeviceID,
		FingerprintSeed: "different-seed-999",
		OSFamily:        "iOS",
	})
	if err != nil {
		t.Fatalf("RegisterDevice with mismatch failed: %v", err)
	}
	if !res2.IdentityMismatch {
		t.Error("expected IdentityMismatch=true when supplied device_id does not match fingerprint")
	}
	if res2.Device.DeviceID == res1.Device.DeviceID {
		t.Error("expected a distinct device record for different fingerprint")
	}
}
