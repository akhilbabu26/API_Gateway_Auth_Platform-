package routing

import (
	"context"
	"errors"
	"platform/jwt"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

var (
	ErrTenantNotResolved = errors.New("tenant could not be resolved")
)

// TenantDirectory resolves verified hosts or tenant slugs to a tenant UUID.
type TenantDirectory interface {
	ResolveTenant(ctx context.Context, host, slug string) (uuid.UUID, error)
}

type resolvedEntry struct {
	tenantID  uuid.UUID
	found     bool
	expiresAt time.Time
}

// TenantResolver securely resolves tenant identity from verified domains, /t/{slug} paths,
// or verified JWT claims. It never trusts client-supplied X-Tenant-ID headers.
type TenantResolver struct {
	directory      TenantDirectory
	tokenManager   *jwt.TokenManager
	expectedIssuer string
	cacheTTL       time.Duration

	mu    sync.RWMutex
	cache map[string]resolvedEntry
}

func NewTenantResolver(directory TenantDirectory, tokenManager *jwt.TokenManager, expectedIssuer string, cacheTTL time.Duration) *TenantResolver {
	if cacheTTL <= 0 {
		cacheTTL = 30 * time.Second
	}
	return &TenantResolver{
		directory:      directory,
		tokenManager:   tokenManager,
		expectedIssuer: expectedIssuer,
		cacheTTL:       cacheTTL,
		cache:          make(map[string]resolvedEntry),
	}
}

// ResolveFiber identifies the tenant for an incoming Fiber request and returns the effective path for route matching.
func (tr *TenantResolver) ResolveFiber(c *fiber.Ctx) (uuid.UUID, string, error) {
	return tr.Resolve(c.UserContext(), c.Hostname(), c.Path(), c.Get("Authorization"))
}

// Resolve identifies the tenant from host, path, or Authorization header without trusting X-Tenant-ID.
func (tr *TenantResolver) Resolve(ctx context.Context, rawHost, rawPath, authHeader string) (uuid.UUID, string, error) {
	reqPath := normalizePath(rawPath)
	host := normalizeHost(rawHost)

	// 1. Check verified custom domain / Host header via directory.
	if host != "" && tr.directory != nil {
		if tid, ok := tr.lookupCached(ctx, "host:"+host, host, ""); ok {
			return tid, reqPath, nil
		}
	}

	// 2. Check path-based tenant slug: /t/{slug} or /t/{slug}/...
	if slug, strippedPath, hasSlug := extractTenantSlug(reqPath); hasSlug && tr.directory != nil {
		if tid, ok := tr.lookupCached(ctx, "slug:"+slug, "", slug); ok {
			return tid, strippedPath, nil
		}
	}

	// 3. Fall back to verified JWT claims if an Authorization Bearer token is present.
	if tr.tokenManager != nil {
		if tid, ok := tr.resolveFromJWT(authHeader); ok {
			return tid, reqPath, nil
		}
	}

	return uuid.Nil, reqPath, ErrTenantNotResolved
}

func (tr *TenantResolver) lookupCached(ctx context.Context, cacheKey, host, slug string) (uuid.UUID, bool) {
	now := time.Now()
	tr.mu.RLock()
	entry, ok := tr.cache[cacheKey]
	tr.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.tenantID, entry.found
	}

	tid, err := tr.directory.ResolveTenant(ctx, host, slug)
	found := err == nil && tid != uuid.Nil

	tr.mu.Lock()
	tr.cache[cacheKey] = resolvedEntry{
		tenantID:  tid,
		found:     found,
		expiresAt: now.Add(tr.cacheTTL),
	}
	tr.mu.Unlock()

	return tid, found
}

func (tr *TenantResolver) resolveFromJWT(rawAuthHeader string) (uuid.UUID, bool) {
	authHeader := strings.TrimSpace(rawAuthHeader)
	if authHeader == "" {
		return uuid.Nil, false
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return uuid.Nil, false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return uuid.Nil, false
	}
	claims, err := tr.tokenManager.ValidateAccessToken(tok)
	if err != nil {
		return uuid.Nil, false
	}
	if tr.expectedIssuer != "" && claims.Issuer != tr.expectedIssuer {
		return uuid.Nil, false
	}
	if claims.TenantID == uuid.Nil {
		return uuid.Nil, false
	}
	return claims.TenantID, true
}

func extractTenantSlug(reqPath string) (slug string, strippedPath string, ok bool) {
	if !strings.HasPrefix(reqPath, "/t/") {
		return "", reqPath, false
	}
	rest := strings.TrimPrefix(reqPath, "/t/")
	if rest == "" {
		return "", reqPath, false
	}
	idx := strings.IndexByte(rest, '/')
	if idx == -1 {
		return rest, "/", true
	}
	slug = rest[:idx]
	if slug == "" {
		return "", reqPath, false
	}
	stripped := rest[idx:]
	if stripped == "" {
		stripped = "/"
	}
	return slug, stripped, true
}
