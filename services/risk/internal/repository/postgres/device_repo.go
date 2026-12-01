package postgres

import (
	"context"
	"errors"

	platformerrs "platform/errors"
	"risk/internal/model"
	"risk/internal/repository/postgres/sqlcgen"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DeviceRepository implements tenant-isolated device persistence via PostgreSQL + RLS.
type DeviceRepository struct {
	pool *pgxpool.Pool
}

// NewDeviceRepository creates a DeviceRepository backed by pgxpool.
func NewDeviceRepository(pool *pgxpool.Pool) *DeviceRepository {
	return &DeviceRepository{pool: pool}
}

func (r *DeviceRepository) GetDeviceByID(ctx context.Context, tenantID, deviceID uuid.UUID) (*model.Device, error) {
	var out *model.Device
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		row, err := q.GetDeviceByID(ctx, sqlcgen.GetDeviceByIDParams{
			TenantID: tenantID,
			DeviceID: deviceID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return platformerrs.ErrNotFound
			}
			return err
		}
		out = mapSQLCDevice(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *DeviceRepository) GetDeviceByFingerprint(ctx context.Context, tenantID uuid.UUID, fpHash string) (*model.Device, error) {
	var out *model.Device
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		row, err := q.GetDeviceByFingerprint(ctx, sqlcgen.GetDeviceByFingerprintParams{
			TenantID:              tenantID,
			ClientFingerprintHash: fpHash,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return platformerrs.ErrNotFound
			}
			return err
		}
		out = mapSQLCDevice(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *DeviceRepository) UpsertDevice(
	ctx context.Context,
	tenantID uuid.UUID,
	userID *uuid.UUID,
	fpHash, osFamily, osVersion, browserFamily, deviceModel string,
) (*model.Device, error) {
	var out *model.Device
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		var pgUser pgtype.UUID
		if userID != nil && *userID != uuid.Nil {
			pgUser = pgtype.UUID{Bytes: *userID, Valid: true}
		}
		row, err := q.UpsertDevice(ctx, sqlcgen.UpsertDeviceParams{
			TenantID:              tenantID,
			UserID:                pgUser,
			ClientFingerprintHash: fpHash,
			OsFamily:              osFamily,
			OsVersion:             osVersion,
			BrowserFamily:         browserFamily,
			DeviceModel:           deviceModel,
		})
		if err != nil {
			return err
		}
		out = mapSQLCDevice(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func mapSQLCDevice(d sqlcgen.Device) *model.Device {
	var uid *uuid.UUID
	if d.UserID.Valid {
		parsed := uuid.UUID(d.UserID.Bytes)
		uid = &parsed
	}
	return &model.Device{
		DeviceID:              d.DeviceID,
		TenantID:              d.TenantID,
		UserID:                uid,
		ClientFingerprintHash: d.ClientFingerprintHash,
		OSFamily:              d.OsFamily,
		OSVersion:             d.OsVersion,
		BrowserFamily:         d.BrowserFamily,
		DeviceModel:           d.DeviceModel,
		Status:                model.DeviceStatus(d.Status),
		LatestRiskScore:       int(d.LatestRiskScore),
		LatestRiskTier:        model.RiskTier(d.LatestRiskTier),
		AssessmentCount:       int(d.AssessmentCount),
		FirstSeenAt:           d.FirstSeenAt,
		LastSeenAt:            d.LastSeenAt,
	}
}
