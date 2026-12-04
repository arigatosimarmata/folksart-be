package middleware

import (
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	HTTPRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total",
		Help: "Total HTTP requests processed partitioned by method, route template, and status.",
	}, []string{"method", "route", "status"})

	HTTPRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "http_request_duration_seconds",
		Help:    "HTTP request duration seconds partitioned by method and route template.",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
	}, []string{"method", "route"})

	AppFallbackTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "app_fallback_total",
		Help: "Total controlled fallbacks triggered by dependency and reason.",
	}, []string{"dependency", "reason"})

	AppCircuitBreakerState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "app_circuit_breaker_state",
		Help: "Circuit breaker state (0=closed, 1=open, 2=half-open).",
	}, []string{"name"})

	AppPanicsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "app_panics_total",
		Help: "Total recovered panics by execution layer.",
	}, []string{"layer"})

	Argon2BulkheadRejectedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "argon2_bulkhead_rejected_total",
		Help: "Total login/hash requests rejected due to Argon2id semaphore bulkhead saturation.",
	})

	OTPDeliveryTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "otp_delivery_total",
		Help: "Total synchronous OTP delivery attempts by provider and status.",
	}, []string{"provider", "status"})

	OutboxDLQTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "outbox_dlq_total",
		Help: "Total outbox events moved to DLQ.",
	})

	DBPoolOpenConnections = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "db_pool_open_connections",
		Help: "Current open MySQL connections.",
	})

	DBPoolInUse = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "db_pool_in_use",
		Help: "Current MySQL connections in use.",
	})

	DBPoolWaitSeconds = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "db_pool_wait_seconds",
		Help: "Cumulative MySQL connection pool wait duration in seconds.",
	})
)

// PrometheusRED records RED metrics using route templates (c.Route().Path) to avoid high cardinality.
func PrometheusRED() fiber.Handler {
	return func(c *fiber.Ctx) error {
		started := time.Now()
		err := c.Next()

		route := c.Route().Path
		if route == "" {
			route = "unmatched"
		}
		status := strconv.Itoa(c.Response().StatusCode())
		HTTPRequestsTotal.WithLabelValues(c.Method(), route, status).Inc()
		HTTPRequestDuration.WithLabelValues(c.Method(), route).Observe(time.Since(started).Seconds())
		return err
	}
}
