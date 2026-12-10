package routing

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type Upstream struct {
	UpstreamID         uuid.UUID `json:"upstream_id"`
	TenantID           uuid.UUID `json:"tenant_id"`
	Name               string    `json:"name"`
	LBStrategy         string    `json:"lb_strategy"`
	TimeoutMS          int       `json:"timeout_ms"`
	MaxRetries         int       `json:"max_retries"`
	CBFailureThreshold int       `json:"cb_failure_threshold"`
	CBCooldownMS       int       `json:"cb_cooldown_ms"`
	CBHalfOpenMaxCalls int       `json:"cb_half_open_max_calls"`
	HealthCheckPath    string    `json:"health_check_path"`
	IsInternalTrusted  bool      `json:"is_internal_trusted"`
	IsActive           bool      `json:"is_active"`
}

type UpstreamTarget struct {
	TargetID   uuid.UUID `json:"target_id"`
	TenantID   uuid.UUID `json:"tenant_id"`
	UpstreamID uuid.UUID `json:"upstream_id"`
	TargetURL  string    `json:"target_url"`
	Weight     int       `json:"weight"`
	IsActive   bool      `json:"is_active"`
}

type Route struct {
	RouteID           uuid.UUID       `json:"route_id"`
	TenantID          uuid.UUID       `json:"tenant_id"`
	UpstreamID        uuid.UUID       `json:"upstream_id"`
	Name              string          `json:"name"`
	Host              string          `json:"host"`
	HTTPMethod        string          `json:"http_method"`
	PathPattern       string          `json:"path_pattern"`
	StripPrefix       string          `json:"strip_prefix"`
	RewritePath       string          `json:"rewrite_path"`
	AuthMode          string          `json:"auth_mode"`
	AllowedRoles      []string        `json:"allowed_roles,omitempty"`
	RiskEnabled       bool            `json:"risk_enabled"`
	RiskFailMode      string          `json:"risk_fail_mode"`
	TimeoutOverrideMS *int            `json:"timeout_override_ms,omitempty"`
	HeaderPolicyJSON  json.RawMessage `json:"header_policy,omitempty"`
	ActiveVersion     int             `json:"active_version"`
	IsActive          bool            `json:"is_active"`
}

type RouteRateLimit struct {
	RouteID           uuid.UUID `json:"route_id"`
	TenantID          uuid.UUID `json:"tenant_id"`
	Enabled           bool      `json:"enabled"`
	RequestsPerWindow int       `json:"requests_per_window"`
	WindowSeconds     int       `json:"window_seconds"`
	KeyStrategy       string    `json:"key_strategy"`
	FailureMode       string    `json:"failure_mode"`
}

type RouteDomain struct {
	DomainID uuid.UUID `json:"domain_id"`
	TenantID uuid.UUID `json:"tenant_id"`
	Hostname string    `json:"hostname"`
	Status   string    `json:"status"`
}

type APIKey struct {
	APIKeyID  uuid.UUID  `json:"api_key_id"`
	TenantID  uuid.UUID  `json:"tenant_id"`
	Name      string     `json:"name"`
	KeyPrefix string     `json:"key_prefix"`
	KeyHash   string     `json:"key_hash,omitempty"`
	Status    string     `json:"status"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type TenantSnapshot struct {
	TenantID      uuid.UUID        `json:"tenant_id"`
	ConfigVersion int64            `json:"config_version"`
	Domains       []RouteDomain    `json:"domains"`
	Upstreams     []Upstream       `json:"upstreams"`
	Targets       []UpstreamTarget `json:"targets"`
	Routes        []Route          `json:"routes"`
	RateLimits    []RouteRateLimit `json:"rate_limits"`
	APIKeys       []APIKey         `json:"api_keys"`
}
