package internal

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"platform/jwt"
)

func TestTenantSlugValidation(t *testing.T) {
	for _, slug := range []string{"acme", "a1", "north-star-2"} {
		if !tenantSlugPattern.MatchString(slug) {
			t.Errorf("expected slug %q to be valid", slug)
		}
	}
	for _, slug := range []string{"", "AcmE", "-acme", "acme-", "has spaces", "a_b"} {
		if tenantSlugPattern.MatchString(slug) {
			t.Errorf("expected slug %q to be invalid", slug)
		}
	}
}

func TestTenantContextIsRequestScoped(t *testing.T) {
	id := uuid.New()
	ctx := context.WithValue(context.Background(), tenantContextKey{}, id)
	got, ok := TenantIDFromContext(ctx)
	if !ok || got != id {
		t.Fatalf("TenantIDFromContext() = (%v, %v), want (%v, true)", got, ok, id)
	}
	if _, ok := TenantIDFromContext(context.Background()); ok {
		t.Fatal("TenantIDFromContext() unexpectedly found identity in empty context")
	}
}

func TestTenantAdminAuthorization(t *testing.T) {
	if isTenantAdmin(nil) {
		t.Fatal("nil claims must not authorize tenant administration")
	}
	for _, tc := range []struct {
		roles []string
		want  bool
	}{{[]string{"member"}, false}, {[]string{"admin"}, true}, {[]string{"member", "admin"}, true}} {
		if got := isTenantAdmin(&jwt.Claims{Roles: tc.roles}); got != tc.want {
			t.Errorf("isTenantAdmin(%v) = %v, want %v", tc.roles, got, tc.want)
		}
	}
}
