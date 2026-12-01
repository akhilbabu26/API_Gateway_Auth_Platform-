package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	platformerrs "platform/errors"
	"risk/internal/model"

	"github.com/google/uuid"
)

// DeviceRepository defines tenant-scoped persistence operations for devices.
type DeviceRepository interface {
	GetDeviceByID(ctx context.Context, tenantID, deviceID uuid.UUID) (*model.Device, error)
	GetDeviceByFingerprint(ctx context.Context, tenantID uuid.UUID, fpHash string) (*model.Device, error)
	UpsertDevice(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, fpHash, osFamily, osVersion, browserFamily, deviceModel string) (*model.Device, error)
}

// RegisterDeviceInput holds normalized attributes for registering or resolving a device.
type RegisterDeviceInput struct {
	DeviceID        *uuid.UUID
	UserID          *uuid.UUID
	FingerprintSeed string
	OSFamily        string
	OSVersion       string
	BrowserFamily   string
	DeviceModel     string
}

// RegisterDeviceResult returns the resolved device profile and whether a supplied device_id mismatched.
type RegisterDeviceResult struct {
	Device           *model.Device `json:"device"`
	IdentityMismatch bool          `json:"identity_mismatch"`
}

// DeviceService handles probabilistic device identification and profile retrieval.
type DeviceService struct {
	repo   DeviceRepository
	pepper []byte
}

// NewDeviceService creates a DeviceService with a server-side HMAC pepper.
func NewDeviceService(repo DeviceRepository, fingerprintPepper string) *DeviceService {
	return &DeviceService{
		repo:   repo,
		pepper: []byte(fingerprintPepper),
	}
}

// ComputeFingerprintHash derives a tenant-scoped HMAC-SHA256 probabilistic fingerprint identifier.
func (s *DeviceService) ComputeFingerprintHash(tenantID uuid.UUID, seed string) string {
	normalized := strings.TrimSpace(seed)
	mac := hmac.New(sha256.New, s.pepper)
	_, _ = mac.Write([]byte(tenantID.String() + ":" + normalized))
	return hex.EncodeToString(mac.Sum(nil))
}

// RegisterDevice resolves or registers a device and verifies any client-supplied device_id.
func (s *DeviceService) RegisterDevice(ctx context.Context, tenantID uuid.UUID, in RegisterDeviceInput) (*RegisterDeviceResult, error) {
	seed := strings.TrimSpace(in.FingerprintSeed)
	if seed == "" {
		return nil, fmt.Errorf("%w: fingerprint_seed is required", platformerrs.ErrBadRequest)
	}

	fpHash := s.ComputeFingerprintHash(tenantID, seed)
	identityMismatch := false

	// Validate supplied device_id belongs to the authenticated tenant and matches expected fingerprint.
	if in.DeviceID != nil && *in.DeviceID != uuid.Nil {
		existing, err := s.repo.GetDeviceByID(ctx, tenantID, *in.DeviceID)
		if err != nil {
			if errors.Is(err, platformerrs.ErrNotFound) {
				identityMismatch = true
			} else {
				return nil, err
			}
		} else if existing.ClientFingerprintHash != fpHash {
			identityMismatch = true
		}
	}

	device, err := s.repo.UpsertDevice(
		ctx,
		tenantID,
		in.UserID,
		fpHash,
		strings.TrimSpace(in.OSFamily),
		strings.TrimSpace(in.OSVersion),
		strings.TrimSpace(in.BrowserFamily),
		strings.TrimSpace(in.DeviceModel),
	)
	if err != nil {
		return nil, err
	}

	return &RegisterDeviceResult{
		Device:           device,
		IdentityMismatch: identityMismatch,
	}, nil
}

// GetDevice retrieves a tenant-scoped device profile.
func (s *DeviceService) GetDevice(ctx context.Context, tenantID, deviceID uuid.UUID) (*model.Device, error) {
	if deviceID == uuid.Nil {
		return nil, fmt.Errorf("%w: invalid device_id", platformerrs.ErrBadRequest)
	}
	return s.repo.GetDeviceByID(ctx, tenantID, deviceID)
}
