package riskclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var ErrCircuitOpen = errors.New("risk client circuit breaker open")

// TelemetryPayload contains client device attributes forwarded to the Risk Engine.
type TelemetryPayload struct {
	FingerprintSeed string `json:"fingerprint_seed"`
	OSFamily        string `json:"os_family,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	BrowserFamily   string `json:"browser_family,omitempty"`
	DeviceModel     string `json:"device_model,omitempty"`
	AppVersion      string `json:"app_version,omitempty"`
	IsEmulator      bool   `json:"is_emulator,omitempty"`
	IsRooted        bool   `json:"is_rooted,omitempty"`
	NetworkType     string `json:"network_type,omitempty"`
}

// EvaluateRequest is the Gateway-to-Risk-Engine evaluation payload.
type EvaluateRequest struct {
	DeviceID   *uuid.UUID       `json:"device_id,omitempty"`
	UserID     *uuid.UUID       `json:"user_id,omitempty"`
	Route      string           `json:"route"`
	HTTPMethod string           `json:"http_method"`
	Telemetry  TelemetryPayload `json:"telemetry"`
}

// EvaluateResponse mirrors the Risk Engine's separated assessment + decision response.
type EvaluateResponse struct {
	Assessment struct {
		AssessmentID uuid.UUID `json:"assessment_id"`
		DeviceID     uuid.UUID `json:"device_id"`
		Score        int       `json:"score"`
		RiskTier     string    `json:"risk_tier"`
	} `json:"assessment"`
	Decision struct {
		DecisionID uuid.UUID `json:"decision_id"`
		Action     string    `json:"action"`
		Reason     string    `json:"reason"`
	} `json:"decision"`
	DegradedMode bool `json:"degraded_mode"`
}

type serviceClaims struct {
	AuthorizedTenants []string `json:"authorized_tenants"`
	jwt.RegisteredClaims
}

// Client calls the Device Risk Engine over internal HTTP with a 200ms deadline and circuit breaker.
type Client struct {
	baseURL       string
	serviceSecret []byte
	httpClient    *http.Client

	mu           sync.Mutex
	failures     int
	openUntil    time.Time
	failureLimit int
	resetAfter   time.Duration
}

// NewClient creates a Risk Engine HTTP client.
func NewClient(baseURL, serviceSecret string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	return &Client{
		baseURL:       strings.TrimRight(baseURL, "/"),
		serviceSecret: []byte(serviceSecret),
		httpClient:    &http.Client{Timeout: timeout},
		failureLimit:  3,
		resetAfter:    15 * time.Second,
	}
}

// Evaluate calls POST /v1/risk/evaluate with X-Service-Auth, X-Tenant-ID, X-Forwarded-For, and Idempotency-Key.
func (c *Client) Evaluate(ctx context.Context, tenantID uuid.UUID, clientIP, idempotencyKey string, req EvaluateRequest) (*EvaluateResponse, error) {
	if !c.allow() {
		return nil, ErrCircuitOpen
	}

	token, err := c.mintServiceToken()
	if err != nil {
		return nil, fmt.Errorf("mint service auth token: %w", err)
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/risk/evaluate", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Tenant-ID", tenantID.String())
	httpReq.Header.Set("X-Service-Auth", "Bearer "+token)
	if clientIP != "" {
		httpReq.Header.Set("X-Forwarded-For", clientIP)
	}
	if idempotencyKey != "" {
		httpReq.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		c.recordFailure()
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		c.recordFailure()
		return nil, fmt.Errorf("risk engine returned %d", resp.StatusCode)
	}
	c.recordSuccess()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("risk engine rejected evaluation with status %d", resp.StatusCode)
	}

	var out EvaluateResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode risk evaluation response: %w", err)
	}
	return &out, nil
}

func (c *Client) mintServiceToken() (string, error) {
	now := time.Now()
	claims := serviceClaims{
		AuthorizedTenants: []string{"*"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "api-gateway",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(1 * time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(c.serviceSecret)
}

func (c *Client) allow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.openUntil.IsZero() {
		return true
	}
	if time.Now().After(c.openUntil) {
		return true
	}
	return false
}

func (c *Client) recordFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures++
	if c.failures >= c.failureLimit {
		c.openUntil = time.Now().Add(c.resetAfter)
	}
}

func (c *Client) recordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = 0
	c.openUntil = time.Time{}
}
