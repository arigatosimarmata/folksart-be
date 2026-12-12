package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/gofiber/fiber/v2"
)

type memIdemMiddlewareRepo struct {
	mu      sync.Mutex
	records map[string]*domain.IdempotencyRecord
}

func newMemIdemMiddlewareRepo() *memIdemMiddlewareRepo {
	return &memIdemMiddlewareRepo{records: make(map[string]*domain.IdempotencyRecord)}
}

func (m *memIdemMiddlewareRepo) Acquire(_ context.Context, scope, idemKey, reqHash string, lockTTL time.Duration) (*domain.IdempotencyRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := scope + "|" + idemKey
	now := time.Now().UTC()
	if existing, ok := m.records[k]; ok {
		if existing.Status == "IN_PROGRESS" && !existing.LockedUntil.After(now) {
			existing.RequestHash = reqHash
			existing.LockedUntil = now.Add(lockTTL)
			return nil, true, nil
		}
		cp := *existing
		return &cp, false, nil
	}
	m.records[k] = &domain.IdempotencyRecord{
		Scope:       scope,
		IdemKey:     idemKey,
		RequestHash: reqHash,
		Status:      "IN_PROGRESS",
		LockedUntil: now.Add(lockTTL),
		CreatedAt:   now,
	}
	return nil, true, nil
}

func (m *memIdemMiddlewareRepo) Complete(_ context.Context, scope, idemKey string, code int, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := scope + "|" + idemKey
	if r, ok := m.records[k]; ok {
		r.Status = "COMPLETED"
		r.ResponseCode = code
		r.ResponseBody = body
	}
	return nil
}

func (m *memIdemMiddlewareRepo) Release(_ context.Context, scope, idemKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := scope + "|" + idemKey
	if r, ok := m.records[k]; ok && r.Status == "IN_PROGRESS" {
		delete(m.records, k)
	}
	return nil
}

func TestIdempotencyMiddlewareReplayMismatchFailureAndScope(t *testing.T) {
	repo := newMemIdemMiddlewareRepo()
	var calls atomic.Int32

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		uid := c.Get("X-Test-User", "usr-1")
		c.SetUserContext(ctxutil.WithActor(c.UserContext(), ctxutil.ActorContext{
			TenantID: "ten-1",
			UserID:   uid,
		}))
		return c.Next()
	})
	app.Post("/api/v1/roles", Idempotency(repo, 30*time.Second), func(c *fiber.Ctx) error {
		n := calls.Add(1)
		var payload struct {
			Name string `json:"name"`
			Fail bool   `json:"fail"`
		}
		_ = c.BodyParser(&payload)
		if payload.Fail {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"code": "BAD_REQUEST"})
		}
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"call": n, "name": payload.Name})
	})

	doPost := func(user, idemKey string, body map[string]any) *http.Response {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-User", user)
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. First request succeeds (201), records response, no replay header
	r1 := doPost("usr-1", "k-1", map[string]any{"name": "auditor"})
	if r1.StatusCode != http.StatusCreated || r1.Header.Get("X-Idempotency-Replayed") != "" {
		t.Fatalf("expected 201 non-replayed, got %d replay=%q", r1.StatusCode, r1.Header.Get("X-Idempotency-Replayed"))
	}
	b1, _ := io.ReadAll(r1.Body)

	// 2. Retry with same key + same body -> replayed 201, handler NOT invoked again
	r2 := doPost("usr-1", "k-1", map[string]any{"name": "auditor"})
	if r2.StatusCode != http.StatusCreated || r2.Header.Get("X-Idempotency-Replayed") != "true" {
		t.Fatalf("expected 201 replayed, got %d replay=%q", r2.StatusCode, r2.Header.Get("X-Idempotency-Replayed"))
	}
	b2, _ := io.ReadAll(r2.Body)
	if string(b1) != string(b2) || calls.Load() != 1 {
		t.Fatalf("expected identical replayed body and calls=1, got calls=%d b1=%s b2=%s", calls.Load(), b1, b2)
	}

	// 3. Same key + different body -> 422 Unprocessable Entity
	r3 := doPost("usr-1", "k-1", map[string]any{"name": "different"})
	if r3.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on mismatched payload, got %d", r3.StatusCode)
	}

	// 4. Different user with same key -> isolated scope, executes cleanly
	r4 := doPost("usr-2", "k-1", map[string]any{"name": "auditor"})
	if r4.StatusCode != http.StatusCreated || calls.Load() != 2 {
		t.Fatalf("expected isolated scope 201 for usr-2 and calls=2, got %d calls=%d", r4.StatusCode, calls.Load())
	}

	// 5. Failed 4xx request releases lock so same key can succeed on retry
	rFail := doPost("usr-1", "k-retry", map[string]any{"name": "ok", "fail": true})
	if rFail.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 failed request, got %d", rFail.StatusCode)
	}
	rRetry := doPost("usr-1", "k-retry", map[string]any{"name": "ok", "fail": false})
	if rRetry.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 after lock release on prior 400, got %d", rRetry.StatusCode)
	}

	// 6. Active IN_PROGRESS lock -> 409 Conflict
	reqBusy := httptest.NewRequest(http.MethodPost, "/api/v1/roles", bytes.NewReader([]byte(`{"name":"busy"}`)))
	reqBusy.Header.Set("Content-Type", "application/json")
	reqBusy.Header.Set("X-Test-User", "usr-1")
	reqBusy.Header.Set("Idempotency-Key", "k-busy")
	sumBusy := sha256.Sum256([]byte(`{"name":"busy"}`))
	_, _, _ = repo.Acquire(context.Background(), "ten-1:usr-1:POST:/api/v1/roles", "k-busy", hex.EncodeToString(sumBusy[:]), 30*time.Second)
	rBusy, err := app.Test(reqBusy, -1)
	if err != nil {
		t.Fatal(err)
	}
	if rBusy.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for IN_PROGRESS idempotency key, got %d", rBusy.StatusCode)
	}
}
