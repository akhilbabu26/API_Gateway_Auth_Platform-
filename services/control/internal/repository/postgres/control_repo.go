package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	platformerrs "platform/errors"
	"control/internal/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ControlRepository implements tenant-isolated control-plane persistence with RLS,
// immutable route versioning, audit logging, and transactional outbox writes.
type ControlRepository struct {
	pool *pgxpool.Pool
}

// NewControlRepository creates a ControlRepository backed by pgxpool.
func NewControlRepository(pool *pgxpool.Pool) *ControlRepository {
	return &ControlRepository{pool: pool}
}

func (r *ControlRepository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

func (r *ControlRepository) CreateUpstream(ctx context.Context, tenantID, actorID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	var out *model.Upstream
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO upstreams (
				tenant_id, name, lb_strategy, timeout_ms, max_retries,
				cb_failure_threshold, cb_cooldown_ms, cb_half_open_max_calls,
				health_check_path, is_internal_trusted, is_active
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, $10)
			RETURNING upstream_id, tenant_id, name, lb_strategy, timeout_ms, max_retries,
				cb_failure_threshold, cb_cooldown_ms, cb_half_open_max_calls,
				health_check_path, is_internal_trusted, is_active, created_at, updated_at`,
			tenantID, u.Name, u.LBStrategy, u.TimeoutMS, u.MaxRetries,
			u.CBFailureThreshold, u.CBCooldownMS, u.CBHalfOpenMaxCalls,
			u.HealthCheckPath, u.IsActive,
		)
		created, err := scanUpstream(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream", created.UpstreamID, "CREATE", created); err != nil {
			return err
		}
		out = created
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListUpstreams(ctx context.Context, tenantID uuid.UUID) ([]model.Upstream, error) {
	var out []model.Upstream
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT upstream_id, tenant_id, name, lb_strategy, timeout_ms, max_retries,
				cb_failure_threshold, cb_cooldown_ms, cb_half_open_max_calls,
				health_check_path, is_internal_trusted, is_active, created_at, updated_at
			FROM upstreams WHERE tenant_id = $1 ORDER BY name ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.Upstream, 0)
		for rows.Next() {
			u, err := scanUpstream(rows)
			if err != nil {
				return err
			}
			out = append(out, *u)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) UpdateUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, u model.Upstream) (*model.Upstream, error) {
	var out *model.Upstream
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE upstreams SET
				name = $3, lb_strategy = $4, timeout_ms = $5, max_retries = $6,
				cb_failure_threshold = $7, cb_cooldown_ms = $8, cb_half_open_max_calls = $9,
				health_check_path = $10, is_active = $11, updated_at = NOW()
			WHERE tenant_id = $1 AND upstream_id = $2
			RETURNING upstream_id, tenant_id, name, lb_strategy, timeout_ms, max_retries,
				cb_failure_threshold, cb_cooldown_ms, cb_half_open_max_calls,
				health_check_path, is_internal_trusted, is_active, created_at, updated_at`,
			tenantID, upstreamID, u.Name, u.LBStrategy, u.TimeoutMS, u.MaxRetries,
			u.CBFailureThreshold, u.CBCooldownMS, u.CBHalfOpenMaxCalls,
			u.HealthCheckPath, u.IsActive,
		)
		updated, err := scanUpstream(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream", updated.UpstreamID, "UPDATE", updated); err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (r *ControlRepository) DeleteUpstream(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM upstreams WHERE tenant_id = $1 AND upstream_id = $2`, tenantID, upstreamID)
		if err != nil {
			return mapPGErr(err)
		}
		if tag.RowsAffected() == 0 {
			return platformerrs.ErrNotFound
		}
		return appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream", upstreamID, "DELETE", map[string]any{"upstream_id": upstreamID})
	})
}

func (r *ControlRepository) AddTarget(ctx context.Context, tenantID, actorID, upstreamID uuid.UUID, targetURL string, weight int, active bool) (*model.UpstreamTarget, error) {
	var out *model.UpstreamTarget
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO upstream_targets (tenant_id, upstream_id, target_url, weight, is_active)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING target_id, tenant_id, upstream_id, target_url, weight, is_active, created_at, updated_at`,
			tenantID, upstreamID, targetURL, weight, active,
		)
		t, err := scanTarget(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream_target", t.TargetID, "CREATE", t); err != nil {
			return err
		}
		out = t
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListTargets(ctx context.Context, tenantID, upstreamID uuid.UUID) ([]model.UpstreamTarget, error) {
	var out []model.UpstreamTarget
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT target_id, tenant_id, upstream_id, target_url, weight, is_active, created_at, updated_at
			FROM upstream_targets WHERE tenant_id = $1 AND upstream_id = $2 ORDER BY created_at ASC`, tenantID, upstreamID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.UpstreamTarget, 0)
		for rows.Next() {
			t, err := scanTarget(rows)
			if err != nil {
				return err
			}
			out = append(out, *t)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) UpdateTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID, weight int, active bool) (*model.UpstreamTarget, error) {
	var out *model.UpstreamTarget
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE upstream_targets SET weight = $4, is_active = $5, updated_at = NOW()
			WHERE tenant_id = $1 AND upstream_id = $2 AND target_id = $3
			RETURNING target_id, tenant_id, upstream_id, target_url, weight, is_active, created_at, updated_at`,
			tenantID, upstreamID, targetID, weight, active,
		)
		t, err := scanTarget(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream_target", t.TargetID, "UPDATE", t); err != nil {
			return err
		}
		out = t
		return nil
	})
	return out, err
}

func (r *ControlRepository) DeleteTarget(ctx context.Context, tenantID, actorID, upstreamID, targetID uuid.UUID) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM upstream_targets WHERE tenant_id = $1 AND upstream_id = $2 AND target_id = $3`, tenantID, upstreamID, targetID)
		if err != nil {
			return mapPGErr(err)
		}
		if tag.RowsAffected() == 0 {
			return platformerrs.ErrNotFound
		}
		return appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "upstream_target", targetID, "DELETE", map[string]any{"target_id": targetID})
	})
}

func (r *ControlRepository) CreateRoute(ctx context.Context, tenantID, actorID uuid.UUID, rt model.Route) (*model.Route, error) {
	var out *model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO routes (
				tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 1, $15)
			RETURNING route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at`,
			tenantID, rt.UpstreamID, rt.Name, rt.Host, rt.HTTPMethod, rt.PathPattern,
			rt.StripPrefix, rt.RewritePath, rt.AuthMode, rt.AllowedRoles, rt.RiskEnabled, rt.RiskFailMode,
			rt.TimeoutOverrideMS, nonEmptyJSON(rt.HeaderPolicyJSON), rt.IsActive,
		)
		created, err := scanRoute(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := insertRouteVersionSnapshot(ctx, tx, tenantID, actorID, created); err != nil {
			return err
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", created.RouteID, "CREATE", created); err != nil {
			return err
		}
		out = created
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListRoutes(ctx context.Context, tenantID uuid.UUID) ([]model.Route, error) {
	var out []model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT r.route_id, r.tenant_id, r.upstream_id, r.name, r.host, r.http_method, r.path_pattern,
				r.strip_prefix, r.rewrite_path, r.auth_mode, r.allowed_roles, r.risk_enabled, r.risk_fail_mode,
				r.timeout_override_ms, r.header_policy_json, r.active_version, r.is_active, r.created_at, r.updated_at,
				rl.route_id, rl.tenant_id, rl.enabled, rl.requests_per_window, rl.window_seconds, rl.key_strategy, rl.failure_mode, rl.updated_at
			FROM routes r
			LEFT JOIN route_rate_limits rl
				ON rl.tenant_id = r.tenant_id AND rl.route_id = r.route_id
			WHERE r.tenant_id = $1
			ORDER BY r.path_pattern ASC, r.http_method ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.Route, 0)
		for rows.Next() {
			var (
				rt          model.Route
				rlRouteID   *uuid.UUID
				rlTenantID  *uuid.UUID
				rlEnabled   *bool
				rlReqs      *int
				rlWindow    *int
				rlKeyStrat  *string
				rlFailMode  *string
				rlUpdatedAt *time.Time
			)
			if err := rows.Scan(
				&rt.RouteID, &rt.TenantID, &rt.UpstreamID, &rt.Name, &rt.Host, &rt.HTTPMethod, &rt.PathPattern,
				&rt.StripPrefix, &rt.RewritePath, &rt.AuthMode, &rt.AllowedRoles, &rt.RiskEnabled, &rt.RiskFailMode,
				&rt.TimeoutOverrideMS, &rt.HeaderPolicyJSON, &rt.ActiveVersion, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
				&rlRouteID, &rlTenantID, &rlEnabled, &rlReqs, &rlWindow, &rlKeyStrat, &rlFailMode, &rlUpdatedAt,
			); err != nil {
				return err
			}
			if rlRouteID != nil && rlTenantID != nil && rlEnabled != nil && rlReqs != nil && rlWindow != nil && rlKeyStrat != nil && rlFailMode != nil && rlUpdatedAt != nil {
				rt.RateLimit = &model.RouteRateLimit{
					RouteID:           *rlRouteID,
					TenantID:          *rlTenantID,
					Enabled:           *rlEnabled,
					RequestsPerWindow: *rlReqs,
					WindowSeconds:     *rlWindow,
					KeyStrategy:       *rlKeyStrat,
					FailureMode:       *rlFailMode,
					UpdatedAt:         *rlUpdatedAt,
				}
			}
			out = append(out, rt)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) UpdateRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rt model.Route) (*model.Route, error) {
	var out *model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE routes SET
				upstream_id = $3, name = $4, host = $5, http_method = $6, path_pattern = $7,
				strip_prefix = $8, rewrite_path = $9, auth_mode = $10, allowed_roles = $11, risk_enabled = $12,
				risk_fail_mode = $13, timeout_override_ms = $14, header_policy_json = $15,
				is_active = $16, active_version = active_version + 1, updated_at = NOW()
			WHERE tenant_id = $1 AND route_id = $2
			RETURNING route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at`,
			tenantID, routeID, rt.UpstreamID, rt.Name, rt.Host, rt.HTTPMethod, rt.PathPattern,
			rt.StripPrefix, rt.RewritePath, rt.AuthMode, rt.AllowedRoles, rt.RiskEnabled, rt.RiskFailMode,
			rt.TimeoutOverrideMS, nonEmptyJSON(rt.HeaderPolicyJSON), rt.IsActive,
		)
		updated, err := scanRoute(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := insertRouteVersionSnapshot(ctx, tx, tenantID, actorID, updated); err != nil {
			return err
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", updated.RouteID, "UPDATE", updated); err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (r *ControlRepository) SetRouteRisk(ctx context.Context, tenantID, actorID, routeID uuid.UUID, enabled bool, failMode string) (*model.Route, error) {
	var out *model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE routes SET
				risk_enabled = $3, risk_fail_mode = $4,
				active_version = active_version + 1, updated_at = NOW()
			WHERE tenant_id = $1 AND route_id = $2
			RETURNING route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at`,
			tenantID, routeID, enabled, failMode,
		)
		updated, err := scanRoute(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := insertRouteVersionSnapshot(ctx, tx, tenantID, actorID, updated); err != nil {
			return err
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", updated.RouteID, "SET_RISK", map[string]any{
			"risk_enabled": enabled, "risk_fail_mode": failMode, "active_version": updated.ActiveVersion,
		}); err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (r *ControlRepository) SetRouteStatus(ctx context.Context, tenantID, actorID, routeID uuid.UUID, active bool) (*model.Route, error) {
	var out *model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE routes SET is_active = $3, active_version = active_version + 1, updated_at = NOW()
			WHERE tenant_id = $1 AND route_id = $2
			RETURNING route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at`,
			tenantID, routeID, active,
		)
		updated, err := scanRoute(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := insertRouteVersionSnapshot(ctx, tx, tenantID, actorID, updated); err != nil {
			return err
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", updated.RouteID, "SET_STATUS", map[string]any{
			"is_active": active, "active_version": updated.ActiveVersion,
		}); err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (r *ControlRepository) DeleteRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM routes WHERE tenant_id = $1 AND route_id = $2`, tenantID, routeID)
		if err != nil {
			return mapPGErr(err)
		}
		if tag.RowsAffected() == 0 {
			return platformerrs.ErrNotFound
		}
		return appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", routeID, "DELETE", map[string]any{"route_id": routeID})
	})
}

func (r *ControlRepository) UpsertRouteRateLimit(ctx context.Context, tenantID, actorID, routeID uuid.UUID, rl model.RouteRateLimit) (*model.RouteRateLimit, error) {
	var out *model.RouteRateLimit
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO route_rate_limits (route_id, tenant_id, enabled, requests_per_window, window_seconds, key_strategy, failure_mode, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
			ON CONFLICT (route_id) DO UPDATE SET
				enabled = EXCLUDED.enabled,
				requests_per_window = EXCLUDED.requests_per_window,
				window_seconds = EXCLUDED.window_seconds,
				key_strategy = EXCLUDED.key_strategy,
				failure_mode = EXCLUDED.failure_mode,
				updated_at = NOW()
			RETURNING route_id, tenant_id, enabled, requests_per_window, window_seconds, key_strategy, failure_mode, updated_at`,
			routeID, tenantID, rl.Enabled, rl.RequestsPerWindow, rl.WindowSeconds, rl.KeyStrategy, rl.FailureMode,
		)
		var res model.RouteRateLimit
		if err := row.Scan(&res.RouteID, &res.TenantID, &res.Enabled, &res.RequestsPerWindow, &res.WindowSeconds, &res.KeyStrategy, &res.FailureMode, &res.UpdatedAt); err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route_rate_limit", routeID, "UPSERT", res); err != nil {
			return err
		}
		out = &res
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListRouteVersions(ctx context.Context, tenantID, routeID uuid.UUID) ([]model.RouteVersion, error) {
	var out []model.RouteVersion
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT route_version_id, tenant_id, route_id, version, snapshot_json, created_by, created_at
			FROM route_versions WHERE tenant_id = $1 AND route_id = $2 ORDER BY version DESC`, tenantID, routeID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.RouteVersion, 0)
		for rows.Next() {
			var v model.RouteVersion
			if err := rows.Scan(&v.RouteVersionID, &v.TenantID, &v.RouteID, &v.Version, &v.SnapshotJSON, &v.CreatedBy, &v.CreatedAt); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) RollbackRoute(ctx context.Context, tenantID, actorID, routeID uuid.UUID, targetVersion int) (*model.Route, error) {
	var out *model.Route
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var snapRaw []byte
		if err := tx.QueryRow(ctx, `
			SELECT snapshot_json FROM route_versions
			WHERE tenant_id = $1 AND route_id = $2 AND version = $3`,
			tenantID, routeID, targetVersion,
		).Scan(&snapRaw); err != nil {
			return mapPGErr(err)
		}

		var snap model.Route
		if err := json.Unmarshal(snapRaw, &snap); err != nil {
			return fmt.Errorf("decode route snapshot: %w", err)
		}

		row := tx.QueryRow(ctx, `
			UPDATE routes SET
				upstream_id = $3, name = $4, host = $5, http_method = $6, path_pattern = $7,
				strip_prefix = $8, rewrite_path = $9, auth_mode = $10, risk_enabled = $11,
				risk_fail_mode = $12, timeout_override_ms = $13, header_policy_json = $14,
				is_active = $15, active_version = active_version + 1, updated_at = NOW()
			WHERE tenant_id = $1 AND route_id = $2
			RETURNING route_id, tenant_id, upstream_id, name, host, http_method, path_pattern,
				strip_prefix, rewrite_path, auth_mode, allowed_roles, risk_enabled, risk_fail_mode,
				timeout_override_ms, header_policy_json, active_version, is_active, created_at, updated_at`,
			tenantID, routeID, snap.UpstreamID, snap.Name, snap.Host, snap.HTTPMethod, snap.PathPattern,
			snap.StripPrefix, snap.RewritePath, snap.AuthMode, snap.RiskEnabled, snap.RiskFailMode,
			snap.TimeoutOverrideMS, nonEmptyJSON(snap.HeaderPolicyJSON), snap.IsActive,
		)
		updated, err := scanRoute(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := insertRouteVersionSnapshot(ctx, tx, tenantID, actorID, updated); err != nil {
			return err
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route", updated.RouteID, "ROLLBACK", map[string]any{
			"rolled_back_to": targetVersion, "new_version": updated.ActiveVersion,
		}); err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (r *ControlRepository) CreateDomain(ctx context.Context, tenantID, actorID uuid.UUID, hostname, token string) (*model.RouteDomain, error) {
	var out *model.RouteDomain
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO route_domains (tenant_id, hostname, verification_token, status)
			VALUES ($1, $2, $3, 'PENDING')
			RETURNING domain_id, tenant_id, hostname, verification_token, status, verified_at, created_at, updated_at`,
			tenantID, hostname, token,
		)
		d, err := scanDomain(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route_domain", d.DomainID, "CREATE", d); err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

func (r *ControlRepository) GetDomain(ctx context.Context, tenantID, domainID uuid.UUID) (*model.RouteDomain, error) {
	var out *model.RouteDomain
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT domain_id, tenant_id, hostname, verification_token, status, verified_at, created_at, updated_at
			FROM route_domains WHERE tenant_id = $1 AND domain_id = $2`, tenantID, domainID)
		d, err := scanDomain(row)
		if err != nil {
			return mapPGErr(err)
		}
		out = d
		return nil
	})
	return out, err
}

func (r *ControlRepository) MarkDomainVerified(ctx context.Context, tenantID, actorID, domainID uuid.UUID) (*model.RouteDomain, error) {
	var out *model.RouteDomain
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE route_domains SET status = 'VERIFIED', verified_at = NOW(), updated_at = NOW()
			WHERE tenant_id = $1 AND domain_id = $2
			RETURNING domain_id, tenant_id, hostname, verification_token, status, verified_at, created_at, updated_at`,
			tenantID, domainID,
		)
		d, err := scanDomain(row)
		if err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "route_domain", d.DomainID, "VERIFY", d); err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListDomains(ctx context.Context, tenantID uuid.UUID) ([]model.RouteDomain, error) {
	var out []model.RouteDomain
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT domain_id, tenant_id, hostname, verification_token, status, verified_at, created_at, updated_at
			FROM route_domains WHERE tenant_id = $1 ORDER BY hostname ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.RouteDomain, 0)
		for rows.Next() {
			d, err := scanDomain(rows)
			if err != nil {
				return err
			}
			out = append(out, *d)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) CreateAPIKey(ctx context.Context, tenantID, actorID uuid.UUID, name, prefix, keyHash string) (*model.APIKey, error) {
	var out *model.APIKey
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO api_keys (tenant_id, name, key_prefix, key_hash, status)
			VALUES ($1, $2, $3, $4, 'ACTIVE')
			RETURNING api_key_id, tenant_id, name, key_prefix, key_hash, status, expires_at, created_at`,
			tenantID, name, prefix, keyHash,
		)
		var k model.APIKey
		if err := row.Scan(&k.APIKeyID, &k.TenantID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.Status, &k.ExpiresAt, &k.CreatedAt); err != nil {
			return mapPGErr(err)
		}
		if err := appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "api_key", k.APIKeyID, "CREATE", map[string]any{"name": name, "prefix": prefix}); err != nil {
			return err
		}
		out = &k
		return nil
	})
	return out, err
}

func (r *ControlRepository) ListAPIKeys(ctx context.Context, tenantID uuid.UUID) ([]model.APIKey, error) {
	var out []model.APIKey
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT api_key_id, tenant_id, name, key_prefix, key_hash, status, expires_at, created_at
			FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.APIKey, 0)
		for rows.Next() {
			var k model.APIKey
			if err := rows.Scan(&k.APIKeyID, &k.TenantID, &k.Name, &k.KeyPrefix, &k.KeyHash, &k.Status, &k.ExpiresAt, &k.CreatedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ControlRepository) RevokeAPIKey(ctx context.Context, tenantID, actorID, keyID uuid.UUID) error {
	return WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE api_keys SET status = 'REVOKED' WHERE tenant_id = $1 AND api_key_id = $2`, tenantID, keyID)
		if err != nil {
			return mapPGErr(err)
		}
		if tag.RowsAffected() == 0 {
			return platformerrs.ErrNotFound
		}
		return appendAuditAndOutbox(ctx, tx, tenantID, &actorID, "api_key", keyID, "REVOKE", map[string]any{"api_key_id": keyID})
	})
}

func (r *ControlRepository) ListAuditLogs(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]model.RouteAuditLog, error) {
	var out []model.RouteAuditLog
	err := WithTenantTx(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT audit_id, tenant_id, actor_user_id, entity_type, entity_id, action, diff_json, created_at
			FROM route_audit_logs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
			tenantID, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]model.RouteAuditLog, 0)
		for rows.Next() {
			var a model.RouteAuditLog
			if err := rows.Scan(&a.AuditID, &a.TenantID, &a.ActorUserID, &a.EntityType, &a.EntityID, &a.Action, &a.DiffJSON, &a.CreatedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func insertRouteVersionSnapshot(ctx context.Context, tx pgx.Tx, tenantID, actorID uuid.UUID, rt *model.Route) error {
	b, err := json.Marshal(rt)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO route_versions (tenant_id, route_id, version, snapshot_json, created_by)
		VALUES ($1, $2, $3, $4, $5)`,
		tenantID, rt.RouteID, rt.ActiveVersion, b, actorID,
	)
	return err
}

func appendAuditAndOutbox(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, actorID *uuid.UUID, entityType string, entityID uuid.UUID, action string, diff any) error {
	diffJSON, err := json.Marshal(diff)
	if err != nil {
		diffJSON = []byte("{}")
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO route_audit_logs (tenant_id, actor_user_id, entity_type, entity_id, action, diff_json)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		tenantID, actorID, entityType, entityID, action, diffJSON,
	); err != nil {
		return err
	}

	var cfgVer int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenant_config_versions (tenant_id, config_version, updated_at)
		VALUES ($1, 1, NOW())
		ON CONFLICT (tenant_id) DO UPDATE
		SET config_version = tenant_config_versions.config_version + 1, updated_at = NOW()
		RETURNING config_version`, tenantID).Scan(&cfgVer); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO config_outbox (tenant_id, event_type, config_version, payload)
		VALUES ($1, $2, $3, $4)`,
		tenantID, entityType+"."+action, cfgVer, diffJSON,
	)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUpstream(s rowScanner) (*model.Upstream, error) {
	var u model.Upstream
	err := s.Scan(
		&u.UpstreamID, &u.TenantID, &u.Name, &u.LBStrategy, &u.TimeoutMS, &u.MaxRetries,
		&u.CBFailureThreshold, &u.CBCooldownMS, &u.CBHalfOpenMaxCalls,
		&u.HealthCheckPath, &u.IsInternalTrusted, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func scanTarget(s rowScanner) (*model.UpstreamTarget, error) {
	var t model.UpstreamTarget
	err := s.Scan(&t.TargetID, &t.TenantID, &t.UpstreamID, &t.TargetURL, &t.Weight, &t.IsActive, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func scanRoute(s rowScanner) (*model.Route, error) {
	var rt model.Route
	err := s.Scan(
		&rt.RouteID, &rt.TenantID, &rt.UpstreamID, &rt.Name, &rt.Host, &rt.HTTPMethod, &rt.PathPattern,
		&rt.StripPrefix, &rt.RewritePath, &rt.AuthMode, &rt.AllowedRoles, &rt.RiskEnabled, &rt.RiskFailMode,
		&rt.TimeoutOverrideMS, &rt.HeaderPolicyJSON, &rt.ActiveVersion, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &rt, nil
}

func scanDomain(s rowScanner) (*model.RouteDomain, error) {
	var d model.RouteDomain
	err := s.Scan(&d.DomainID, &d.TenantID, &d.Hostname, &d.VerificationToken, &d.Status, &d.VerifiedAt, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func nonEmptyJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return []byte("{}")
	}
	return raw
}

func mapPGErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return platformerrs.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return platformerrs.ErrConflict
		case "23503":
			return fmt.Errorf("%w: referenced resource not found or in use", platformerrs.ErrConflict)
		}
	}
	return err
}
