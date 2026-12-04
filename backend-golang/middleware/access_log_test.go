package middleware

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/logger"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
)

func TestAccessLogStatusCorrelationAndRedaction(t *testing.T) {
	dir := t.TempDir()
	t.Logf("Scratch directory (Go testing cleanup): %s", dir)
	l, err := logger.New(logger.Options{AppName: "http-test", ServiceName: "folksart-iam", Environment: "test",
		Directory: dir, ToFile: true, Level: "info",
		MaxSizeMB: 1, MaxBackups: 3, RetentionDays: 7, MaintenanceInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	app := fiber.New(fiber.Config{Immutable: true})
	app.Use(RequestID(), AccessLog(l), recover.New())
	app.Get("/users/:id", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusCreated) })
	app.Get("/fail", func(c *fiber.Ctx) error {
		return fiber.NewError(fiber.StatusUnprocessableEntity, "private-error-detail")
	})
	app.Get("/panic", func(c *fiber.Ctx) error { panic("private-panic-detail") })
	for _, tc := range []struct {
		url, route string
		status     int
	}{
		{"/users/private-user?token=private-token", "/users/:id", 201},
		{"/fail", "/fail", 422}, {"/panic", "/panic", 500},
	} {
		req := httptest.NewRequest("GET", tc.url, nil)
		req.Header.Set("X-Request-ID", "request-123")
		req.Header.Set("Authorization", "Bearer private-credential")
		req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		response, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != tc.status || response.Header.Get("X-Request-ID") != "request-123" {
			t.Fatalf("response = %d, request ID %s", response.StatusCode, response.Header.Get("X-Request-ID"))
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "http-test-*.log"))
	if err != nil || len(files) != 1 {
		t.Fatalf("log files = %v, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "private-") {
		t.Fatalf("sensitive request data was logged: %s", data)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("access entries = %d", len(lines))
	}
	for i, want := range []int{201, 422, 500} {
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["http.status"] != float64(want) || entry["request_id"] != "request-123" || entry["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("entry = %v", entry)
		}
		if i == 0 && entry["http.path"] != "/users/:id" {
			t.Fatalf("route template not logged: %v", entry)
		}
	}
}

func TestRequestIDBounds(t *testing.T) {
	for _, id := range []string{"", strings.Repeat("x", 65), "line\nbreak", "space here", "bad.dot"} {
		if validRequestID(id) {
			t.Fatalf("unsafe ID accepted: %q", id)
		}
	}
	if !validRequestID("upstream-request_123") {
		t.Fatal("valid upstream ID rejected")
	}
	app := fiber.New()
	app.Use(RequestID())
	app.Get("/", func(c *fiber.Ctx) error { return c.SendStatus(200) })
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Request-ID", strings.Repeat("x", 65))
	response, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if got := response.Header.Get("X-Request-ID"); !validRequestID(got) || len(got) != 36 {
		t.Fatalf("invalid ID not replaced with UUIDv7: %q", got)
	}
}
