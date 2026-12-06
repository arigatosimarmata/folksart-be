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

	// Live always returns 200 ok
	respLive, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if err != nil {
		t.Fatal(err)
	}
	var liveBody struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(respLive.Body).Decode(&liveBody); err != nil {
		t.Fatal(err)
	}
	respLive.Body.Close()
	if respLive.StatusCode != http.StatusOK || liveBody.Status != "ok" {
		t.Fatalf("expected /health/live 200 status=ok, got code=%d body=%+v", respLive.StatusCode, liveBody)
	}

	warnCount := 0
	h.SetWarnLogger(func(string, error) { warnCount++ })

	// Degradable failure returns 200 degraded and invokes warn logger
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
	if body.Status != "degraded" || body.Checks["redis_authz_cache"] != "degraded" || warnCount != 1 {
		t.Fatalf("unexpected degraded payload: %+v warnCount=%d", body, warnCount)
	}

	// All checks passing returns 200 ready
	hHealthy := NewHealthHandler("folksart-iam", "v1.0.0",
		map[string]HealthCheckFunc{"mysql_primary": func(context.Context) error { return nil }},
		map[string]HealthCheckFunc{"redis_authz_cache": func(context.Context) error { return nil }},
	)
	appHealthy := fiber.New()
	appHealthy.Get("/health/ready", hHealthy.Ready)
	respOK, err := appHealthy.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	var okBody struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(respOK.Body).Decode(&okBody)
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || okBody.Status != "ready" {
		t.Fatalf("expected 200 status=ready, got code=%d body=%+v", respOK.StatusCode, okBody)
	}

	// Draining returns 503 shutting_down on /health/ready while /health/live stays 200 ok
	h.SetDraining()
	respLiveDrain, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if err != nil {
		t.Fatal(err)
	}
	respLiveDrain.Body.Close()
	if respLiveDrain.StatusCode != http.StatusOK {
		t.Fatalf("expected /health/live 200 during drain, got %d", respLiveDrain.StatusCode)
	}
	respDrain, err := app.Test(httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	var drainBody struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(respDrain.Body).Decode(&drainBody)
	respDrain.Body.Close()
	if respDrain.StatusCode != http.StatusServiceUnavailable || drainBody.Status != "shutting_down" {
		t.Fatalf("expected 503 shutting_down during drain, got code=%d body=%+v", respDrain.StatusCode, drainBody)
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
