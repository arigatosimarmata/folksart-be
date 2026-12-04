package middleware

import (
	"strings"

	"folksart-be/backend-golang/internal/ctxutil"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// RequestID validates incoming X-Request-ID against ^[A-Za-z0-9_-]{1,64}$
// (anti log-injection), generates UUIDv7 when absent/invalid, and extracts W3C traceparent.
func RequestID() fiber.Handler {
	return func(c *fiber.Ctx) error {
		reqID := c.Get("X-Request-ID")
		if !validRequestID(reqID) {
			v7, err := uuid.NewV7()
			if err != nil {
				reqID = uuid.NewString()
			} else {
				reqID = v7.String()
			}
		}

		c.Set("X-Request-ID", reqID)
		ctx := ctxutil.WithRequestID(c.UserContext(), reqID)

		if tp := strings.TrimSpace(c.Get("traceparent")); tp != "" {
			if traceID, ok := extractTraceID(tp); ok {
				ctx = ctxutil.WithTraceParent(ctx, tp)
				ctx = ctxutil.WithTraceID(ctx, traceID)
			}
		}

		c.SetUserContext(ctx)
		return c.Next()
	}
}

func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, ch := range id {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

// extractTraceID parses W3C traceparent "00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>".
func extractTraceID(tp string) (string, bool) {
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[2]) != 16 {
		return "", false
	}
	for _, ch := range parts[1] {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return "", false
		}
	}
	return strings.ToLower(parts[1]), true
}
