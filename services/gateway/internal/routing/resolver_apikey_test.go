package routing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func TestAPIKeyResolution_EndToEnd(t *testing.T) {
	projectID := uuid.New()
	rawKey := "gw_live_test_key_1234567890"
	sum := sha256.Sum256([]byte(rawKey))
	keyHash := hex.EncodeToString(sum[:])

	var receivedHash string
	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/resolve/api-key" && r.Method == http.MethodPost {
			var body struct {
				APIKeyHash string `json:"api_key_hash"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			receivedHash = body.APIKeyHash
			if body.APIKeyHash != keyHash {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"tenant_id": projectID.String()})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer controlSrv.Close()

	client := NewControlHTTPClient(controlSrv.URL, "test-internal-service-secret-32-chars", 2*time.Second)
	store := NewRouteStore(nil, client, 30*time.Second)
	resolver := NewTenantResolver(store, nil, "", 30*time.Second)

	app := fiber.New()
	app.Post("/payments", func(c *fiber.Ctx) error {
		tid, effectivePath, err := resolver.ResolveFiber(c)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": err.Error()})
		}
		return c.Status(fiber.StatusOK).JSON(fiber.Map{
			"project_id": tid.String(),
			"path":       effectivePath,
		})
	})

	t.Run("valid X-API-Key resolves project without JWT or slug", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/payments", nil)
		req.Header.Set("X-API-Key", rawKey)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if receivedHash != keyHash {
			t.Fatalf("control received hash %q, want %q", receivedHash, keyHash)
		}
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out["project_id"] != projectID.String() {
			t.Fatalf("project_id = %q, want %q", out["project_id"], projectID.String())
		}
	})

	t.Run("invalid X-API-Key is rejected with 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/payments", nil)
		req.Header.Set("X-API-Key", "gw_live_wrong_key")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("app.Test failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	})
}
