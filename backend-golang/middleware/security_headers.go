package middleware

import (
	"github.com/gofiber/fiber/v2"
)

// SecurityHeaders enforces strict transport/frame security headers and strips
// any spoofed X-Internal-Identity-JWT header arriving from external clients (ADR-005 / SEC-11).
func SecurityHeaders(stripInternalJWT bool) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if stripInternalJWT {
			c.Request().Header.Del("X-Internal-Identity-JWT")
		}
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		c.Set("Referrer-Policy", "no-referrer")
		return c.Next()
	}
}
