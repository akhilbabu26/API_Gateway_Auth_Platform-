package model

import (
	"time"

	"github.com/google/uuid"
)

type AdminHealthSummary struct {
	Healthy   int `json:"healthy"`
	Unhealthy int `json:"unhealthy"`
	Unknown   int `json:"unknown"`
	Total     int `json:"total"`
}

type AdminOverview struct {
	TotalUsers     int                `json:"total_users"`
	ActiveUsers    int                `json:"active_users"`
	SuspendedUsers int                `json:"suspended_users"`
	PendingUsers   int                `json:"pending_users"`
	TotalTenants   int                `json:"total_tenants"`
	TotalProjects  int                `json:"total_projects"`
	TotalRoutes    int                `json:"total_routes"`
	ActiveRoutes   int                `json:"active_routes"`
	TotalUpstreams int                `json:"total_upstreams"`
	OverallHealth  string             `json:"overall_health"`
	HealthSummary  AdminHealthSummary `json:"health_summary"`
}

type AdminUser struct {
	UserID    uuid.UUID `json:"user_id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Status    string    `json:"status"`
	Roles     []string  `json:"roles"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AdminUserProject struct {
	ProjectID   uuid.UUID `json:"project_id"`
	ProjectName string    `json:"project_name"`
	Role        string    `json:"role"`
	Status      string    `json:"status"`
}

type AdminUserDetail struct {
	AdminUser
	Projects []AdminUserProject `json:"projects"`
}

type AdminTenant struct {
	TenantID     uuid.UUID `json:"tenant_id"`
	Name         string    `json:"name"`
	Slug         string    `json:"slug"`
	Status       string    `json:"status"`
	MemberCount  int       `json:"member_count"`
	ProjectCount int       `json:"project_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type AdminTenantMember struct {
	UserID   uuid.UUID `json:"user_id"`
	Name     string    `json:"name"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	Status   string    `json:"status"`
	JoinedAt time.Time `json:"joined_at"`
}

type AdminTenantProject struct {
	ProjectID   uuid.UUID `json:"project_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	OwnerID     uuid.UUID `json:"owner_id"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AdminTenantDetail struct {
	AdminTenant
	Members  []AdminTenantMember  `json:"members"`
	Projects []AdminTenantProject `json:"projects"`
}

type AdminProject struct {
	ProjectID     uuid.UUID `json:"project_id"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	OwnerID       uuid.UUID `json:"owner_id"`
	OwnerName     string    `json:"owner_name"`
	OwnerEmail    string    `json:"owner_email"`
	TenantID      uuid.UUID `json:"tenant_id"`
	TenantName    string    `json:"tenant_name"`
	Status        string    `json:"status"`
	RouteCount    int       `json:"route_count"`
	UpstreamCount int       `json:"upstream_count"`
	MemberCount   int       `json:"member_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type AdminUpstreamDetail struct {
	Upstream
	Targets []UpstreamTarget `json:"targets"`
}

type AdminProjectDetail struct {
	AdminProject
	Members   []AdminTenantMember   `json:"members"`
	Routes    []Route               `json:"routes"`
	Upstreams []AdminUpstreamDetail `json:"upstreams"`
}

type ServiceHealthItem struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"` // Healthy | Unhealthy | Unknown
	LatencyMS int64     `json:"latency_ms"`
	Detail    string    `json:"detail"`
	CheckedAt time.Time `json:"checked_at"`
}

type SystemHealthReport struct {
	OverallStatus string              `json:"overall_status"`
	CheckedAt     time.Time           `json:"checked_at"`
	Services      []ServiceHealthItem `json:"services"`
}

type AdminHealthTarget struct {
	ID   string
	Name string
	URL  string
}
