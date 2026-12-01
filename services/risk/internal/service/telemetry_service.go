package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	platformerrs "platform/errors"
	"risk/internal/engine"
	"risk/internal/model"

	"github.com/google/uuid"
)

// TelemetryRepository defines tenant-scoped persistence and profiling queries for telemetry.
type TelemetryRepository interface {
	InsertTelemetryEvent(ctx context.Context, ev model.TelemetryEvent) (*model.TelemetryEvent, bool, error)
	GetLatestTelemetryForDevice(ctx context.Context, tenantID, deviceID uuid.UUID) (*model.TelemetryEvent, error)
	CountRecentTelemetryForDevice(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error)
	CountDistinctUsersOnDevice(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error)
}

// TelemetrySignalInput captures normalized client SDK telemetry attributes.
type TelemetrySignalInput struct {
	FingerprintSeed string
	OSFamily        string
	OSVersion       string
	BrowserFamily   string
	DeviceModel     string
	AppVersion      string
	IsEmulator      bool
	IsRooted        bool
	NetworkType     string
}

// IngestTelemetryInput captures a telemetry ingestion request with trusted server metadata.
type IngestTelemetryInput struct {
	DeviceID       *uuid.UUID
	UserID         *uuid.UUID
	IdempotencyKey string
	ClientIP       *netip.Addr // Populated exclusively from trusted Gateway headers
	Signals        TelemetrySignalInput
}

// IngestTelemetryResult returns the stored telemetry event, resolved device, and derived context.
type IngestTelemetryResult struct {
	Event            *model.TelemetryEvent    `json:"event"`
	Device           *model.Device            `json:"device"`
	IdentityMismatch bool                     `json:"identity_mismatch"`
	Replayed         bool                     `json:"replayed"`
	EvalContext      engine.EvaluationContext `json:"-"`
}

// TelemetryService normalizes telemetry, enriches behavioral signals, and updates device profiles.
type TelemetryService struct {
	deviceSvc *DeviceService
	repo      TelemetryRepository
	nowFn     func() time.Time
}

// NewTelemetryService creates a TelemetryService.
func NewTelemetryService(deviceSvc *DeviceService, repo TelemetryRepository) *TelemetryService {
	return &TelemetryService{
		deviceSvc: deviceSvc,
		repo:      repo,
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// Ingest resolves the device, derives behavioral signals, and durably stores telemetry.
func (s *TelemetryService) Ingest(ctx context.Context, tenantID uuid.UUID, in IngestTelemetryInput) (*IngestTelemetryResult, error) {
	if len(in.IdempotencyKey) > 128 {
		return nil, fmt.Errorf("%w: Idempotency-Key exceeds maximum length of 128", platformerrs.ErrBadRequest)
	}

	devRes, err := s.deviceSvc.RegisterDevice(ctx, tenantID, RegisterDeviceInput{
		DeviceID:        in.DeviceID,
		UserID:          in.UserID,
		FingerprintSeed: in.Signals.FingerprintSeed,
		OSFamily:        in.Signals.OSFamily,
		OSVersion:       in.Signals.OSVersion,
		BrowserFamily:   in.Signals.BrowserFamily,
		DeviceModel:     in.Signals.DeviceModel,
	})
	if err != nil {
		return nil, err
	}

	now := s.nowFn()
	prevTelemetry, err := s.repo.GetLatestTelemetryForDevice(ctx, tenantID, devRes.Device.DeviceID)
	if err != nil && !errors.Is(err, platformerrs.ErrNotFound) {
		return nil, err
	}

	count1h, err := s.repo.CountRecentTelemetryForDevice(ctx, tenantID, devRes.Device.DeviceID, now.Add(-1*time.Hour))
	if err != nil {
		return nil, err
	}

	distinctUsers24h, err := s.repo.CountDistinctUsersOnDevice(ctx, tenantID, devRes.Device.DeviceID, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}

	ipChanged := false
	if in.ClientIP != nil && prevTelemetry != nil && prevTelemetry.ClientIP != nil {
		ipChanged = *in.ClientIP != *prevTelemetry.ClientIP
	}

	ageMinutes := int(now.Sub(devRes.Device.FirstSeenAt).Minutes())
	if ageMinutes < 0 {
		ageMinutes = 0
	}

	appVersion := strings.TrimSpace(in.Signals.AppVersion)
	networkType := strings.ToLower(strings.TrimSpace(in.Signals.NetworkType))
	osFamily := strings.TrimSpace(in.Signals.OSFamily)

	evalCtx := engine.EvaluationContext{
		IsEmulator:             boolValPtr(in.Signals.IsEmulator),
		IsRooted:               boolValPtr(in.Signals.IsRooted),
		OSFamily:               nonEmptyStrPtr(osFamily),
		AppVersion:             nonEmptyStrPtr(appVersion),
		NetworkType:            nonEmptyStrPtr(networkType),
		DeviceAgeMinutes:       intValPtr(ageMinutes),
		TelemetryCount1h:       intValPtr(count1h + 1),
		DistinctUsers24h:       intValPtr(distinctUsers24h),
		IPChanged:              boolValPtr(ipChanged),
		DeviceIdentityMismatch: boolValPtr(devRes.IdentityMismatch),
	}
	if devRes.Device.AssessmentCount > 0 {
		evalCtx.PreviousRiskScore = intValPtr(devRes.Device.LatestRiskScore)
	}

	normalizedSignals := map[string]any{
		"os_family":                osFamily,
		"app_version":              appVersion,
		"network_type":             networkType,
		"is_emulator":              in.Signals.IsEmulator,
		"is_rooted":                in.Signals.IsRooted,
		"ip_changed":               ipChanged,
		"device_identity_mismatch": devRes.IdentityMismatch,
	}

	stored, replayed, err := s.repo.InsertTelemetryEvent(ctx, model.TelemetryEvent{
		TenantID:          tenantID,
		DeviceID:          devRes.Device.DeviceID,
		UserID:            in.UserID,
		IdempotencyKey:    strings.TrimSpace(in.IdempotencyKey),
		ClientIP:          in.ClientIP,
		IsEmulator:        in.Signals.IsEmulator,
		IsRooted:          in.Signals.IsRooted,
		AppVersion:        appVersion,
		NetworkType:       networkType,
		NormalizedSignals: normalizedSignals,
	})
	if err != nil {
		return nil, err
	}

	return &IngestTelemetryResult{
		Event:            stored,
		Device:           devRes.Device,
		IdentityMismatch: devRes.IdentityMismatch,
		Replayed:         replayed,
		EvalContext:      evalCtx,
	}, nil
}

func boolValPtr(v bool) *bool { return &v }
func intValPtr(v int) *int    { return &v }
func nonEmptyStrPtr(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}
