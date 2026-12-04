package middleware

import (
	"strconv"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/gofiber/fiber/v2"
)

// RedisRateLimit enforces sliding-window rate limits backed by Redis Session & Control Store (noeviction).
// When failClosed is true and Redis is unavailable, requests fail closed with 503 SERVICE_UNAVAILABLE (DEG-01).
func RedisRateLimit(limiter domain.RateLimiter, scope string, limit int, window time.Duration, failClosed bool, keyFn func(*fiber.Ctx) string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if limiter == nil {
			if failClosed {
				return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
			}
			AppFallbackTotal.WithLabelValues("redis_ratelimit", "nil_limiter").Inc()
			return c.Next()
		}

		identifier := c.IP()
		if keyFn != nil {
			if k := keyFn(c); k != "" {
				identifier = k
			}
		}

		allowed, retryAfter, err := limiter.Allow(c.UserContext(), scope, identifier, limit, window)
		if err != nil {
			if failClosed {
				return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
			}
			AppFallbackTotal.WithLabelValues("redis_ratelimit", "redis_error").Inc()
			return c.Next()
		}

		if !allowed {
			if retryAfter <= 0 {
				retryAfter = 1
			}
			c.Set("Retry-After", strconv.Itoa(retryAfter))
			return httputil.WriteErrorResponse(c, &errs.AppError{
				StatusCode:        429,
				Code:              errs.CodeRateLimited,
				Message:           "rate limit exceeded",
				RetryAfterSeconds: retryAfter,
				Err:               errs.ErrRateLimited,
			})
		}

		return c.Next()
	}
}

// ActorOrIPKey builds a rate-limit identifier preferring authenticated user ID when present.
func ActorOrIPKey(c *fiber.Ctx) string {
	if actor, ok := ctxutil.GetActor(c.UserContext()); ok && actor.UserID != "" {
		return actor.UserID
	}
	return c.IP()
}
