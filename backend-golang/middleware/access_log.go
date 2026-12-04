package middleware

import (
	"time"

	"folksart-be/backend-golang/internal/logger"
	"github.com/gofiber/fiber/v2"
	"go.uber.org/zap"
)

// AccessLog records ECS-compatible request metadata without query strings, bodies, or credentials.
func AccessLog(l *logger.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		started := time.Now()
		err := c.Next()
		if err != nil {
			// Render errors before recording the final status, as Fiber's built-in
			// logger does. Never include raw handler errors in access logs.
			if renderErr := c.App().Config().ErrorHandler(c, err); renderErr != nil {
				_ = c.SendStatus(fiber.StatusInternalServerError)
			}
		}
		route := c.Route().Path
		if route == "" {
			route = "unmatched"
		}
		latencyMs := float64(time.Since(started).Microseconds()) / 1000.0
		l.For(c.UserContext()).Info("http_request",
			zap.String("http.method", c.Method()),
			zap.String("http.path", route),
			zap.Int("http.status", c.Response().StatusCode()),
			zap.Float64("latency_ms", latencyMs),
		)
		return nil
	}
}
