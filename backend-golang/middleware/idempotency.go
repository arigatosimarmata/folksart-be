package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/gofiber/fiber/v2"
)

// Idempotency enforces request idempotency via the Idempotency-Key header for
// mutating endpoints that do not already manage idempotency inside their own transaction.
func Idempotency(repo domain.IdempotencyRepository, lockTTL time.Duration) fiber.Handler {
	if lockTTL <= 0 {
		lockTTL = 30 * time.Second
	}
	return func(c *fiber.Ctx) error {
		if repo == nil {
			return c.Next()
		}
		idemKey := strings.TrimSpace(c.Get("Idempotency-Key"))
		if idemKey == "" {
			return c.Next()
		}

		actorPrefix := "anonymous"
		if actor, ok := ctxutil.GetActor(c.UserContext()); ok && actor.UserID != "" {
			actorPrefix = actor.TenantID + ":" + actor.UserID
		}
		routePath := c.Path()
		if r := c.Route(); r != nil && r.Path != "" {
			routePath = r.Path
		}
		scope := fmt.Sprintf("%s:%s:%s", actorPrefix, c.Method(), routePath)
		sum := sha256.Sum256(c.Body())
		reqHash := hex.EncodeToString(sum[:])

		rec, acquired, err := repo.Acquire(c.UserContext(), scope, idemKey, reqHash, lockTTL)
		if err != nil {
			return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
		}
		if !acquired {
			if rec == nil {
				return httputil.WriteErrorResponse(c, errs.ErrConflict)
			}
			if rec.RequestHash != reqHash {
				return httputil.WriteErrorResponse(c, errs.ErrUnprocessableEntity)
			}
			if rec.Status == "COMPLETED" {
				code := rec.ResponseCode
				if code == 0 {
					code = fiber.StatusOK
				}
				c.Set("X-Idempotency-Replayed", "true")
				c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSONCharsetUTF8)
				return c.Status(code).SendString(rec.ResponseBody)
			}
			return httputil.WriteErrorResponse(c, errs.ErrConflict)
		}

		settled := false
		defer func() {
			if !settled {
				releaseIdempotencyLock(repo, scope, idemKey)
			}
		}()

		nextErr := c.Next()
		status := c.Response().StatusCode()
		if nextErr != nil || status < fiber.StatusOK || status >= fiber.StatusMultipleChoices {
			releaseIdempotencyLock(repo, scope, idemKey)
			settled = true
			return nextErr
		}

		rawBody := append([]byte(nil), c.Response().Body()...)
		if len(rawBody) == 0 || !json.Valid(rawBody) {
			rawBody = []byte("{}")
		}
		if err := repo.Complete(c.UserContext(), scope, idemKey, status, string(rawBody)); err != nil {
			releaseIdempotencyLock(repo, scope, idemKey)
			settled = true
			return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
		}
		settled = true
		return nil
	}
}

func releaseIdempotencyLock(repo domain.IdempotencyRepository, scope, idemKey string) {
	releaser, ok := repo.(domain.IdempotencyReleaser)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = releaser.Release(ctx, scope, idemKey)
}
