package routing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

const (
	ConfigInvalidateChannel = "gw:config:invalidate"
	defaultL1TTL            = 30 * time.Second
	redisReadTimeout        = 50 * time.Millisecond
)

// SnapshotFetcher fetches authoritative tenant configuration snapshots from Control API.
type SnapshotFetcher interface {
	FetchSnapshot(ctx context.Context, tenantID uuid.UUID) (*TenantSnapshot, error)
	ResolveTenant(ctx context.Context, host, slug string) (uuid.UUID, error)
	ResolveTenantByAPIKeyHash(ctx context.Context, keyHash string) (uuid.UUID, error)
}

type l1Entry struct {
	snapshot  *TenantSnapshot
	fetchedAt time.Time
}

// ControlHTTPClient fetches snapshots from Control API using X-Service-Auth.
type ControlHTTPClient struct {
	baseURL    string
	secret     []byte
	httpClient *http.Client
}

func NewControlHTTPClient(baseURL, serviceSecret string, timeout time.Duration) *ControlHTTPClient {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	return &ControlHTTPClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		secret:     []byte(serviceSecret),
		httpClient: &http.Client{Timeout: timeout},
	}
}

func (c *ControlHTTPClient) FetchSnapshot(ctx context.Context, tenantID uuid.UUID) (*TenantSnapshot, error) {
	tok, err := c.mintToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/internal/v1/tenants/"+tenantID.String()+"/snapshot", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Service-Auth", "Bearer "+tok)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control snapshot returned status %d", resp.StatusCode)
	}
	var snap TenantSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (c *ControlHTTPClient) ResolveTenant(ctx context.Context, host, slug string) (uuid.UUID, error) {
	tok, err := c.mintToken()
	if err != nil {
		return uuid.Nil, err
	}
	u := fmt.Sprintf("%s/internal/v1/resolve?host=%s&slug=%s", c.baseURL, url.QueryEscape(host), url.QueryEscape(slug))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return uuid.Nil, err
	}
	req.Header.Set("X-Service-Auth", "Bearer "+tok)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return uuid.Nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return uuid.Nil, fmt.Errorf("control resolve returned status %d", resp.StatusCode)
	}
	var body struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return uuid.Nil, err
	}
	return uuid.Parse(body.TenantID)
}

func (c *ControlHTTPClient) ResolveTenantByAPIKeyHash(ctx context.Context, keyHash string) (uuid.UUID, error) {
	tok, err := c.mintToken()
	if err != nil {
		return uuid.Nil, err
	}
	payload, _ := json.Marshal(struct {
		APIKeyHash string `json:"api_key_hash"`
	}{APIKeyHash: keyHash})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/v1/resolve/api-key", bytes.NewReader(payload))
	if err != nil {
		return uuid.Nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Service-Auth", "Bearer "+tok)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return uuid.Nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return uuid.Nil, fmt.Errorf("control api-key resolve returned status %d", resp.StatusCode)
	}
	var body struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return uuid.Nil, err
	}
	return uuid.Parse(body.TenantID)
}

func (c *ControlHTTPClient) mintToken() (string, error) {
	now := time.Now()
	claims := struct {
		AuthorizedServices []string `json:"authorized_services"`
		jwt.RegisteredClaims
	}{
		AuthorizedServices: []string{"control"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "api-gateway",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(1 * time.Minute)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(c.secret)
}

// RouteStore provides L1 in-memory + L2 Redis + Control API fallback with monotonic version checks.
type RouteStore struct {
	rdb     *redis.Client
	fetcher SnapshotFetcher
	l1TTL   time.Duration
	nowFn   func() time.Time

	mu      sync.RWMutex
	l1      map[uuid.UUID]l1Entry
	hostMap map[string]uuid.UUID
	sf      singleflight.Group
}

func NewRouteStore(rdb *redis.Client, fetcher SnapshotFetcher, l1TTL time.Duration) *RouteStore {
	if l1TTL <= 0 {
		l1TTL = defaultL1TTL
	}
	return &RouteStore{
		rdb:     rdb,
		fetcher: fetcher,
		l1TTL:   l1TTL,
		nowFn:   func() time.Time { return time.Now().UTC() },
		l1:      make(map[uuid.UUID]l1Entry),
		hostMap: make(map[string]uuid.UUID),
	}
}

// GetSnapshot returns the tenant's configuration snapshot from L1, Redis L2, or Control API.
func (s *RouteStore) GetSnapshot(ctx context.Context, tenantID uuid.UUID) (*TenantSnapshot, error) {
	s.mu.RLock()
	entry, ok := s.l1[tenantID]
	s.mu.RUnlock()

	if ok && s.nowFn().Sub(entry.fetchedAt) < s.l1TTL {
		return entry.snapshot, nil
	}

	res, err, _ := s.sf.Do("snap:"+tenantID.String(), func() (any, error) {
		snap, err := s.loadFromL2OrControl(ctx, tenantID)
		if err != nil {
			// Serve stale L1 snapshot on transient outage so active traffic isn't dropped
			// and disabled routes are never flipped to enabled.
			if ok && entry.snapshot != nil {
				return entry.snapshot, nil
			}
			return nil, err
		}
		s.storeL1(tenantID, snap)
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(*TenantSnapshot), nil
}

func (s *RouteStore) ResolveTenantByAPIKeyHash(ctx context.Context, keyHash string) (uuid.UUID, error) {
	if s.fetcher == nil {
		return uuid.Nil, fmt.Errorf("control fetcher not configured")
	}
	return s.fetcher.ResolveTenantByAPIKeyHash(ctx, keyHash)
}

// ResolveTenant resolves a tenant UUID from a verified hostname or slug.
func (s *RouteStore) ResolveTenant(ctx context.Context, host, slug string) (uuid.UUID, error) {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if cleanHost != "" {
		s.mu.RLock()
		tid, ok := s.hostMap[cleanHost]
		s.mu.RUnlock()
		if ok {
			return tid, nil
		}
	}
	if s.fetcher == nil {
		return uuid.Nil, fmt.Errorf("no snapshot fetcher configured")
	}
	tid, err := s.fetcher.ResolveTenant(ctx, cleanHost, slug)
	if err != nil {
		return uuid.Nil, err
	}
	if cleanHost != "" {
		s.mu.Lock()
		s.hostMap[cleanHost] = tid
		s.mu.Unlock()
	}
	return tid, nil
}

// HandleInvalidationMessage processes a Pub/Sub payload ("<tenant_id>:<config_version>").
func (s *RouteStore) HandleInvalidationMessage(ctx context.Context, payload string) {
	parts := strings.SplitN(strings.TrimSpace(payload), ":", 2)
	tid, err := uuid.Parse(parts[0])
	if err != nil || tid == uuid.Nil {
		return
	}
	var announcedVer int64
	if len(parts) == 2 {
		announcedVer, _ = strconv.ParseInt(parts[1], 10, 64)
	}

	s.mu.RLock()
	cur, has := s.l1[tid]
	s.mu.RUnlock()
	if has && announcedVer > 0 && cur.snapshot.ConfigVersion >= announcedVer {
		return
	}

	if snap, err := s.loadFromL2OrControl(ctx, tid); err == nil {
		s.storeL1(tid, snap)
	} else {
		s.mu.Lock()
		delete(s.l1, tid)
		s.mu.Unlock()
	}
}

// StartInvalidationListener subscribes to Redis Pub/Sub for immediate L1 updates.
func (s *RouteStore) StartInvalidationListener(ctx context.Context) {
	if s.rdb == nil {
		return
	}
	sub := s.rdb.Subscribe(ctx, ConfigInvalidateChannel)
	defer sub.Close()

	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			s.HandleInvalidationMessage(ctx, msg.Payload)
		}
	}
}

// StartReconciler periodically reconciles active L1 tenants to recover from missed Pub/Sub events.
func (s *RouteStore) StartReconciler(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = s.l1TTL
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.RLock()
			ids := make([]uuid.UUID, 0, len(s.l1))
			for id := range s.l1 {
				ids = append(ids, id)
			}
			s.mu.RUnlock()

			for _, id := range ids {
				if snap, err := s.loadFromL2OrControl(ctx, id); err == nil {
					s.storeL1(id, snap)
				}
			}
		}
	}
}

func (s *RouteStore) loadFromL2OrControl(ctx context.Context, tenantID uuid.UUID) (*TenantSnapshot, error) {
	if s.rdb != nil {
		opCtx, cancel := context.WithTimeout(ctx, redisReadTimeout)
		raw, err := s.rdb.Get(opCtx, "gw:config:"+tenantID.String()).Bytes()
		cancel()
		if err == nil {
			var snap TenantSnapshot
			if uerr := json.Unmarshal(raw, &snap); uerr == nil {
				return &snap, nil
			}
		}
	}
	if s.fetcher == nil {
		return nil, fmt.Errorf("redis unavailable and no control fetcher configured")
	}
	return s.fetcher.FetchSnapshot(ctx, tenantID)
}

func (s *RouteStore) storeL1(tenantID uuid.UUID, snap *TenantSnapshot) {
	if snap == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.l1[tenantID]; ok && cur.snapshot != nil && snap.ConfigVersion < cur.snapshot.ConfigVersion {
		// Reject stale out-of-order snapshots
		return
	}
	s.l1[tenantID] = l1Entry{
		snapshot:  snap,
		fetchedAt: s.nowFn(),
	}
	for _, d := range snap.Domains {
		if d.Status == "VERIFIED" {
			s.hostMap[strings.ToLower(d.Hostname)] = tenantID
		}
	}
}

// CachedSnapshots returns a slice of all currently cached L1 tenant snapshots.
func (s *RouteStore) CachedSnapshots() []*TenantSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*TenantSnapshot, 0, len(s.l1))
	for _, entry := range s.l1 {
		if entry.snapshot != nil {
			out = append(out, entry.snapshot)
		}
	}
	return out
}
