package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/gofiber/fiber/v2"
)

type stubAuthV1MeUsecase struct {
	domain.AuthV1Usecase
	user *domain.IAMUser
}

func (s *stubAuthV1MeUsecase) Me(_ context.Context, _, _ string) (*domain.IAMUser, error) {
	cp := *s.user
	return &cp, nil
}

func TestAuthV1HandlerMeExposesPhoneOnlyForOwner(t *testing.T) {
	newApp := func(user *domain.IAMUser) *fiber.App {
		h := NewAuthV1Handler(&stubAuthV1MeUsecase{user: user}, time.Second, nil)
		app := fiber.New()
		app.Get("/api/v1/auth/me", func(c *fiber.Ctx) error {
			c.SetUserContext(ctxutil.WithActor(c.UserContext(), ctxutil.ActorContext{
				UserID:    user.ID,
				TenantID:  user.TenantID,
				ActorType: user.UserType,
				Scopes:    []string{"ciam:profile:read"},
			}))
			return h.Me(c)
		})
		return app
	}

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	t.Run("includes phone when set on authenticated user", func(t *testing.T) {
		user := &domain.IAMUser{
			ID:        "0193a810-0000-7000-8000-000000000001",
			TenantID:  "0193a800-0000-7000-8000-000000000001",
			Name:      "Customer Demo",
			Username:  "customer_demo",
			Email:     "customer@example.com",
			Phone:     "+6281234567890",
			UserType:  "customer",
			Status:    "Active",
			KYCStatus: "Unverified",
			CreatedAt: now,
		}
		resp, err := newApp(user).Test(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil))
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
		}

		var body struct {
			Data map[string]any `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Data["phone"] != "+6281234567890" {
			t.Fatalf("expected phone=+6281234567890, got %#v", body.Data["phone"])
		}
		if body.Data["actorType"] != "customer" || body.Data["userType"] != "customer" {
			t.Fatalf("expected customer actorType and userType, got actorType=%#v userType=%#v", body.Data["actorType"], body.Data["userType"])
		}
	})

	t.Run("omits phone key when empty and keeps toUserDTO free of phone PII", func(t *testing.T) {
		user := &domain.IAMUser{
			ID:        "0193a810-0000-7000-8000-000000000002",
			TenantID:  "0193a800-0000-7000-8000-000000000001",
			Name:      "Workforce Reviewer",
			Username:  "reviewer",
			Email:     "reviewer@example.com",
			Phone:     "",
			UserType:  "workforce",
			Status:    "Active",
			KYCStatus: "Verified",
			CreatedAt: now,
		}
		resp, err := newApp(user).Test(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil))
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
		}

		var body struct {
			Data map[string]any `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if _, exists := body.Data["phone"]; exists {
			t.Fatalf("expected empty phone to be omitted, got %#v", body.Data["phone"])
		}

		user.Phone = "+6281234567890"
		rawBulk, err := json.Marshal(toUserDTO(user))
		if err != nil {
			t.Fatalf("marshal toUserDTO: %v", err)
		}
		var bulkMap map[string]any
		if err := json.Unmarshal(rawBulk, &bulkMap); err != nil {
			t.Fatalf("unmarshal toUserDTO: %v", err)
		}
		if _, exists := bulkMap["phone"]; exists {
			t.Fatalf("expected toUserDTO not to expose phone PII, got %#v", bulkMap["phone"])
		}
	})
}
