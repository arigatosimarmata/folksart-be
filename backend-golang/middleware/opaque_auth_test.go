package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	goredis "github.com/redis/go-redis/v9"
)

type failingSessionStore struct {
	domain.SessionStore
}

func (f *failingSessionStore) GetAccessSession(context.Context, string) (*domain.SessionCacheRecord, error) {
	return nil, errors.New("redis connection refused")
}

type failingRateLimiter struct{}

func (f *failingRateLimiter) Allow(context.Context, string, string, int, time.Duration) (bool, int, error) {
	return false, 0, errors.New("redis connection refused")
}

// SEC-03, SEC-11, DEG-01 verification at HTTP middleware boundary.
func TestOpaqueAuth_SEC03_SEC11_DEG01(t *testing.T) {
	mr := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = cli.Close() })

	store := redis.NewSessionStore(cli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")

	limRaw, limHash, _ := opaqueMgr.GenerateLimitedRevokeToken()
	fullRaw, fullHash, _ := opaqueMgr.GenerateAccessToken()

	_ = store.SaveAccessSession(context.Background(), limHash, domain.SessionCacheRecord{
		SessionID: "lim-1", UserID: "usr-1", TenantID: "t-1", ActorType: "customer",
		IsLimitedRevoke: true, Scopes: []string{"sessions:list"}, ExpiresAt: time.Now().UTC().Add(3 * time.Minute),
	}, 3*time.Minute)
	_ = store.SaveAccessSession(context.Background(), fullHash, domain.SessionCacheRecord{
		SessionID: "sess-1", UserID: "usr-1", TenantID: "t-1", ActorType: "customer",
		IsLimitedRevoke: false, Scopes: []string{"ciam:profile:read"}, ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)

	app := fiber.New(fiber.Config{Immutable: true})
	app.Use(SecurityHeaders(true))
	app.Get("/api/v1/sessions", OpaqueAuth(store, opaqueMgr, true), func(c *fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})
	app.Get("/api/v1/auth/me", OpaqueAuth(store, opaqueMgr, false), func(c *fiber.Ctx) error {
		// SEC-11: spoofed header must be stripped
		if c.Get("X-Internal-Identity-JWT") != "" {
			return c.SendStatus(http.StatusInternalServerError)
		}
		return c.SendStatus(http.StatusOK)
	})

	// SEC-03: limited_action_token allowed on /sessions, forbidden on /auth/me
	reqSess := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	reqSess.Header.Set("Authorization", "Bearer "+limRaw)
	respSess, _ := app.Test(reqSess)
	respSess.Body.Close()
	if respSess.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /sessions with limited token, got %d", respSess.StatusCode)
	}

	reqMeLim := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqMeLim.Header.Set("Authorization", "Bearer "+limRaw)
	respMeLim, _ := app.Test(reqMeLim)
	respMeLim.Body.Close()
	if respMeLim.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 FORBIDDEN on /auth/me with limited token, got %d", respMeLim.StatusCode)
	}

	// SEC-11: spoofed X-Internal-Identity-JWT stripped on public ingress
	reqSpoof := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+fullRaw)
	reqSpoof.Header.Set("X-Internal-Identity-JWT", "forged.jwt.token")
	respSpoof, _ := app.Test(reqSpoof)
	respSpoof.Body.Close()
	if respSpoof.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 (spoofed header stripped), got %d", respSpoof.StatusCode)
	}

	// DEG-01: Redis Session Store down -> fail closed 503
	appDown := fiber.New()
	appDown.Get("/auth/me", OpaqueAuth(&failingSessionStore{}, opaqueMgr, false), func(c *fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})
	appDown.Post("/auth/login", RedisRateLimit(&failingRateLimiter{}, "login", 10, time.Minute, true, nil), func(c *fiber.Ctx) error {
		return c.SendStatus(http.StatusOK)
	})

	reqDown := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	reqDown.Header.Set("Authorization", "Bearer "+fullRaw)
	respDown, _ := appDown.Test(reqDown)
	respDown.Body.Close()
	if respDown.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Redis session store down, got %d", respDown.StatusCode)
	}

	reqRLDown := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	respRLDown, _ := appDown.Test(reqRLDown)
	respRLDown.Body.Close()
	if respRLDown.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Redis rate limit store down, got %d", respRLDown.StatusCode)
	}
}
