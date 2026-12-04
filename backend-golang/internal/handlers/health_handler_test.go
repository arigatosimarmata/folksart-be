package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestHealthReadyCriticalVsDegradable(t *testing.T) {
	app := fiber.New()
	h := NewHealthHandler("folksart-iam", "v1.0.0",
		map[string]HealthCheckFunc{
			"mysql_primary": func(context.Context) error { return nil },
			"redis_session": func(context.Context) error { return nil },
		},
		map[string]HealthCheckFunc{
			"redis_authz_cache": func(context.Context) error { return errors.New("cache evicted") },
		},
	)
	app.Get("/health/live", h.Live)
	app.Get("/health/ready", h.Ready)

	// Degradable failure still returns 200 ready
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when only degradable check fails, got %d", resp.StatusCode)
	}
	var body struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ready" || body.Checks["redis_authz_cache"] != "degraded" {
		t.Fatalf("unexpected ready payload: %+v", body)
	}

	// Draining returns 503 immediately
	h.SetDraining()
	respDrain, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	respDrain.Body.Close()
	if respDrain.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 during drain, got %d", respDrain.StatusCode)
	}

	// Critical dependency failure returns 503
	h2 := NewHealthHandler("folksart-iam", "v1.0.0",
		map[string]HealthCheckFunc{
			"mysql_primary": func(context.Context) error { return errors.New("db down") },
		},
		nil,
	)
	app2 := fiber.New()
	app2.Get("/health/ready", h2.Ready)
	respCrit, err := app2.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	respCrit.Body.Close()
	if respCrit.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when critical dependency down, got %d", respCrit.StatusCode)
	}
}
