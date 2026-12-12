package domain

import (
	"context"
	"time"
)

type IdempotencyRecord struct {
	Scope        string
	IdemKey      string
	RequestHash  string
	Status       string // "IN_PROGRESS" | "COMPLETED"
	ResponseCode int
	ResponseBody string
	LockedUntil  time.Time
	CreatedAt    time.Time
}

type IdempotencyRepository interface {
	Acquire(ctx context.Context, scope, idemKey, requestHash string, lockTTL time.Duration) (existing *IdempotencyRecord, acquired bool, err error)
	Complete(ctx context.Context, scope, idemKey string, responseCode int, responseBody string) error
}

// IdempotencyReleaser is an optional interface allowing HTTP idempotency middleware
// to release in-progress locks when a downstream handler fails before completion.
type IdempotencyReleaser interface {
	Release(ctx context.Context, scope, idemKey string) error
}
