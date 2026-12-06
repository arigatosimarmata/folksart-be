package handlers

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v2"
)

type HealthCheckFunc func(ctx context.Context) error

type HealthHandler struct {
	serviceName  string
	version      string
	draining     atomic.Bool
	critical     map[string]HealthCheckFunc
	degradable   map[string]HealthCheckFunc
	checkTimeout time.Duration
	warnFn       func(check string, err error)
}

func NewHealthHandler(serviceName, version string, critical, degradable map[string]HealthCheckFunc) *HealthHandler {
	return &HealthHandler{
		serviceName:  serviceName,
		version:      version,
		critical:     critical,
		degradable:   degradable,
		checkTimeout: 2 * time.Second,
	}
}

// SetWarnLogger registers an optional callback invoked when a degradable readiness dependency fails.
func (h *HealthHandler) SetWarnLogger(fn func(check string, err error)) {
	h.warnFn = fn
}

// SetDraining marks the instance as draining during graceful shutdown so
// /health/ready immediately returns 503 for load-balancer traffic removal.
func (h *HealthHandler) SetDraining() {
	h.draining.Store(true)
}

func (h *HealthHandler) IsDraining() bool {
	return h.draining.Load()
}

// Live handles GET /health/live and GET /api/v1/health/live.
// Always performs zero network calls and returns 200 OK even during graceful draining.
// @Summary Liveness probe
// @Description Zero-dependency Kubernetes liveness probe (also exposed at /health/live)
// @Tags Health
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /health/live [get]
func (h *HealthHandler) Live(c *fiber.Ctx) error {
	return c.Status(http.StatusOK).JSON(fiber.Map{
		"status":    "ok",
		"service":   h.serviceName,
		"version":   h.version,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Ready handles GET /health/ready and GET /api/v1/health/ready.
// Critical dependency failures or draining return 503; degradable dependency failures keep 200 with status="degraded".
// @Summary Readiness probe
// @Description Checks critical and degradable dependencies (also exposed at /health/ready)
// @Tags Health
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 503 {object} map[string]interface{}
// @Router /health/ready [get]
func (h *HealthHandler) Ready(c *fiber.Ctx) error {
	if h.draining.Load() {
		return c.Status(http.StatusServiceUnavailable).JSON(fiber.Map{
			"status":  "shutting_down",
			"version": h.version,
			"checks":  map[string]string{},
		})
	}

	ctx, cancel := context.WithTimeout(c.UserContext(), h.checkTimeout)
	defer cancel()

	checks := make(map[string]string, len(h.critical)+len(h.degradable))
	ready := true
	degraded := false

	for name, fn := range h.critical {
		if fn == nil {
			checks[name] = "down"
			ready = false
			continue
		}
		if err := fn(ctx); err != nil {
			checks[name] = "down"
			ready = false
		} else {
			checks[name] = "up"
		}
	}

	for name, fn := range h.degradable {
		if fn == nil {
			checks[name] = "disabled"
			continue
		}
		if err := fn(ctx); err != nil {
			checks[name] = "degraded"
			degraded = true
			if h.warnFn != nil {
				h.warnFn(name, err)
			}
		} else {
			checks[name] = "up"
		}
	}

	statusCode := http.StatusOK
	statusText := "ready"
	if !ready {
		statusCode = http.StatusServiceUnavailable
		statusText = "not_ready"
	} else if degraded {
		statusText = "degraded"
	}

	return c.Status(statusCode).JSON(fiber.Map{
		"status":  statusText,
		"version": h.version,
		"checks":  checks,
	})
}
