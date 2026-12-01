package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	platformerrs "platform/errors"
	"risk/internal/model"
	"risk/internal/repository/postgres/sqlcgen"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TelemetryRepository implements tenant-scoped telemetry persistence via PostgreSQL + RLS.
type TelemetryRepository struct {
	pool *pgxpool.Pool
}

// NewTelemetryRepository creates a TelemetryRepository backed by pgxpool.
func NewTelemetryRepository(pool *pgxpool.Pool) *TelemetryRepository {
	return &TelemetryRepository{pool: pool}
}

func (r *TelemetryRepository) InsertTelemetryEvent(ctx context.Context, ev model.TelemetryEvent) (*model.TelemetryEvent, bool, error) {
	var out *model.TelemetryEvent
	var replayed bool

	err := WithTenantTx(ctx, r.pool, ev.TenantID, func(q *sqlcgen.Queries) error {
		var pgUser pgtype.UUID
		if ev.UserID != nil && *ev.UserID != uuid.Nil {
			pgUser = pgtype.UUID{Bytes: *ev.UserID, Valid: true}
		}

		var pgIdem pgtype.Text
		if ev.IdempotencyKey != "" {
			pgIdem = pgtype.Text{String: ev.IdempotencyKey, Valid: true}
		}

		var pgASN pgtype.Int4
		if ev.ASN != nil {
			pgASN = pgtype.Int4{Int32: int32(*ev.ASN), Valid: true}
		}

		signalsJSON, err := json.Marshal(ev.NormalizedSignals)
		if err != nil {
			signalsJSON = []byte("{}")
		}

		row, err := q.InsertTelemetryEvent(ctx, sqlcgen.InsertTelemetryEventParams{
			TenantID:          ev.TenantID,
			DeviceID:          ev.DeviceID,
			UserID:            pgUser,
			IdempotencyKey:    pgIdem,
			ClientIp:          ev.ClientIP,
			IpCountry:         ev.IPCountry,
			Asn:               pgASN,
			IsEmulator:        ev.IsEmulator,
			IsRooted:          ev.IsRooted,
			AppVersion:        ev.AppVersion,
			NetworkType:       ev.NetworkType,
			NormalizedSignals: signalsJSON,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) && ev.IdempotencyKey != "" {
				existing, gerr := q.GetTelemetryByIdempotencyKey(ctx, sqlcgen.GetTelemetryByIdempotencyKeyParams{
					TenantID:       ev.TenantID,
					IdempotencyKey: pgIdem,
				})
				if gerr != nil {
					return gerr
				}
				out = mapSQLCTelemetry(existing)
				replayed = true
				return nil
			}
			return err
		}
		out = mapSQLCTelemetry(row)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, replayed, nil
}

func (r *TelemetryRepository) GetLatestTelemetryForDevice(ctx context.Context, tenantID, deviceID uuid.UUID) (*model.TelemetryEvent, error) {
	var out *model.TelemetryEvent
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		row, err := q.GetLatestTelemetryForDevice(ctx, sqlcgen.GetLatestTelemetryForDeviceParams{
			TenantID: tenantID,
			DeviceID: deviceID,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return platformerrs.ErrNotFound
			}
			return err
		}
		out = mapSQLCTelemetry(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *TelemetryRepository) CountRecentTelemetryForDevice(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error) {
	var count int
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		c, err := q.CountRecentTelemetryForDevice(ctx, sqlcgen.CountRecentTelemetryForDeviceParams{
			TenantID:   tenantID,
			DeviceID:   deviceID,
			ReceivedAt: since,
		})
		if err != nil {
			return err
		}
		count = int(c)
		return nil
	})
	return count, err
}

func (r *TelemetryRepository) CountDistinctUsersOnDevice(ctx context.Context, tenantID, deviceID uuid.UUID, since time.Time) (int, error) {
	var count int
	err := WithTenantTx(ctx, r.pool, tenantID, func(q *sqlcgen.Queries) error {
		c, err := q.CountDistinctUsersOnDevice(ctx, sqlcgen.CountDistinctUsersOnDeviceParams{
			TenantID:   tenantID,
			DeviceID:   deviceID,
			ReceivedAt: since,
		})
		if err != nil {
			return err
		}
		count = int(c)
		return nil
	})
	return count, err
}

func mapSQLCTelemetry(t sqlcgen.TelemetryEvent) *model.TelemetryEvent {
	var uid *uuid.UUID
	if t.UserID.Valid {
		parsed := uuid.UUID(t.UserID.Bytes)
		uid = &parsed
	}
	var asn *int
	if t.Asn.Valid {
		v := int(t.Asn.Int32)
		asn = &v
	}
	var signals map[string]any
	if len(t.NormalizedSignals) > 0 {
		_ = json.Unmarshal(t.NormalizedSignals, &signals)
	}
	var ipCopy *netip.Addr
	if t.ClientIp != nil {
		v := *t.ClientIp
		ipCopy = &v
	}
	return &model.TelemetryEvent{
		EventID:           t.EventID,
		TenantID:          t.TenantID,
		DeviceID:          t.DeviceID,
		UserID:            uid,
		IdempotencyKey:    t.IdempotencyKey.String,
		ClientIP:          ipCopy,
		IPCountry:         t.IpCountry,
		ASN:               asn,
		IsEmulator:        t.IsEmulator,
		IsRooted:          t.IsRooted,
		AppVersion:        t.AppVersion,
		NetworkType:       t.NetworkType,
		NormalizedSignals: signals,
		ReceivedAt:        t.ReceivedAt,
	}
}
