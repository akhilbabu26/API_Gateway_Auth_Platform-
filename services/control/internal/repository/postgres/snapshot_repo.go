package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	platformerrs "platform/errors"
	"control/internal/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OutboxEvent represents an unpublished transactional outbox row.
type OutboxEvent struct {
	OutboxID      uuid.UUID
	TenantID      uuid.UUID
	EventType     string
	ConfigVersion int64
	Payload       json.RawMessage
	CreatedAt     time.Time
}

// GetTenantSnapshot loads the full active Gateway configuration snapshot for a tenant inside RLS.
func (r *ControlRepository) GetTenantSnapshot(ctx context.Context, tenantID uuid.UUID) (*model.TenantSnapshot, error) {
	snap := &model.TenantSnapshot{
		TenantID:      tenantID,
		ConfigVersion: 1,
		Domains:       make([]model.RouteDomain, 0),
		Upstreams:     make([]model.Upstream, 0),
		Targets:       make([]model.UpstreamTarget, 0),
		Routes:        make([]model.Route, 0),
		RateLimits:    make([]model.RouteRateLimit, 0),
		APIKeys:       make([]model.APIKey, 0),
	}

	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var ver int64
		if err := tx.QueryRow(ctx, `SELECT config_version FROM tenant_config_versions WHERE tenant_id = $1`, tenantID).Scan(&ver); err == nil {
			snap.ConfigVersion = ver
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		// Verified domains
		dRows, err := tx.Query(ctx, `SELECT domain_id, tenant_id, hostname, verification_token, status, verified_at, created_at, updated_at FROM route_domains WHERE tenant_id = $1 AND status = 'VERIFIED'`, tenantID)
		if err != nil {
			return err
		}
		for dRows.Next() {
			d, err := scanDomain(dRows)
			if err != nil {
				dRows.Close()
				return err
			}
			snap.Domains = append(snap.Domains, *d)
		}
		dRows.Close()

		// Active upstreams
		uRows, err := tx.Query(ctx, `
			SELECT upstream_id, tenant_id, name, lb_strategy, timeout_ms, max_retries,
				cb_failure_threshold, cb_cooldown_ms, cb_half_open_max_calls,
				health_check_path, is_internal_trusted, is_active, created_at, updated_at
			FROM upstreams WHERE tenant_id = $1 AND is_active = TRUE`, tenantID)
		if err != nil {
			return err
		}
		for uRows.Next() {
			u, err := scanUpstream(uRows)
			if err != nil {
				uRows.Close()
				return err
			}
			snap.Upstreams = append(snap.Upstreams, *u)
		}
		uRows.Close()

		// Active targets
		tRows, err := tx.Query(ctx, `
			SELECT target_id, tenant_id, upstream_id, target_url, weight, is_active, created_at, updated_at
			FROM upstream_targets WHERE tenant_id = $1 AND is_active = TRUE`, tenantID)
		if err != nil {
			return err
		}
		for tRows.Next() {
			t, err := scanTarget(tRows)
			if err != nil {
				tRows.Close()
				return err
			}
			snap.Targets = append(snap.Targets, *t)
		}
		tRows.Close()

		// Active routes
		rRows, err := tx.Query(ctx, `
			SELECT route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at
			FROM routes WHERE tenant_id = $1 AND is_active = TRUE`, tenantID)
		if err != nil {
			return err
		}
		for rRows.Next() {
			rt, err := scanRoute(rRows)
			if err != nil {
				rRows.Close()
				return err
			}
			snap.Routes = append(snap.Routes, *rt)
		}
		rRows.Close()

		// Rate limits
		rlRows, err := tx.Query(ctx, `
			SELECT route_id, tenant_id, enabled, requests_per_window, window_seconds, key_strategy, failure_mode, updated_at
			FROM route_rate_limits WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		for rlRows.Next() {
			var rl model.RouteRateLimit
			if err := rlRows.Scan(&rl.RouteID, &rl.TenantID, &rl.Enabled, &rl.RequestsPerWindow, &rl.WindowSeconds, &rl.KeyStrategy, &rl.FailureMode, &rl.UpdatedAt); err != nil {
				rlRows.Close()
				return err
			}
			snap.RateLimits = append(snap.RateLimits, rl)
		}
		rlRows.Close()

		// Active API keys (hashes only)
		kRows, err := tx.Query(ctx, `
			SELECT api_key_id, tenant_id, name, key_prefix, key_hash, status, expires_at, created_at
			FROM api_keys WHERE tenant_id = $1 AND status = 'ACTIVE'`, tenantID)
		if err != nil {
			return err
		}
		for kRows.Next() {
			var k model.APIKey
			if err := kRows.Scan(&k.APIKeyID, &k.TenantID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.Status, &k.ExpiresAt, &k.CreatedAt); err != nil {
				kRows.Close()
				return err
			}
			snap.APIKeys = append(snap.APIKeys, k)
		}
		kRows.Close()

		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// ResolveTenantByAPIKeyHash resolves an active tenant UUID from a SHA-256 API key hash.
func (r *ControlRepository) ResolveTenantByAPIKeyHash(ctx context.Context, keyHash string) (uuid.UUID, error) {
	var tid uuid.UUID
	err := r.pool.QueryRow(ctx, `
		SELECT k.tenant_id
		FROM api_keys k
		JOIN tenants t ON t.tenant_id = k.tenant_id
		WHERE k.key_hash = $1
		  AND k.status = 'ACTIVE'
		  AND (k.expires_at IS NULL OR k.expires_at > NOW())
		  AND t.status = 'ACTIVE'
		LIMIT 1`,
		strings.ToLower(strings.TrimSpace(keyHash)),
	).Scan(&tid)
	if errors.Is(err, pgx.ErrNoRows) || tid == uuid.Nil {
		return uuid.Nil, platformerrs.ErrNotFound
	}
	return tid, err
}

// ResolveTenantByHostOrSlug resolves a tenant UUID from a verified custom domain or tenant slug.
func (r *ControlRepository) ResolveTenantByHostOrSlug(ctx context.Context, host, slug string) (uuid.UUID, error) {
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		var tid *uuid.UUID
		err := r.pool.QueryRow(ctx, `SELECT resolve_verified_domain_tenant($1)`, h).Scan(&tid)
		if err == nil && tid != nil && *tid != uuid.Nil {
			return *tid, nil
		}
	}
	if s := strings.ToLower(strings.TrimSpace(slug)); s != "" {
		var tid uuid.UUID
		err := r.pool.QueryRow(ctx, `SELECT tenant_id FROM tenants WHERE slug = $1 AND status = 'ACTIVE' LIMIT 1`, s).Scan(&tid)
		if err == nil && tid != uuid.Nil {
			return tid, nil
		}
	}
	return uuid.Nil, platformerrs.ErrNotFound
}

// FetchUnpublishedOutbox returns unpublished outbox events for a tenant or across tenants (when tenantID == uuid.Nil).
func (r *ControlRepository) FetchUnpublishedOutbox(ctx context.Context, tenantID uuid.UUID, limit int) ([]OutboxEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []OutboxEvent
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT outbox_id, tenant_id, event_type, config_version, payload, created_at
			FROM config_outbox
			WHERE tenant_id = $1 AND published_at IS NULL
			ORDER BY created_at ASC
			LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ev OutboxEvent
			if err := rows.Scan(&ev.OutboxID, &ev.TenantID, &ev.EventType, &ev.ConfigVersion, &ev.Payload, &ev.CreatedAt); err != nil {
				return err
			}
			out = append(out, ev)
		}
		return rows.Err()
	})
	return out, err
}

// MarkOutboxPublished marks an outbox event as published.
func (r *ControlRepository) MarkOutboxPublished(ctx context.Context, tenantID, outboxID uuid.UUID) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE config_outbox SET published_at = NOW() WHERE tenant_id = $1 AND outbox_id = $2`, tenantID, outboxID)
		return err
	})
}
