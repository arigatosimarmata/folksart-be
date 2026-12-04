package domain

import (
	"context"
	"time"
)

type OutboxEvent struct {
	ID             string
	TenantID       string
	AggregateID    string
	AggregateSeq   uint64
	EventType      string
	IdempotencyKey string
	PayloadJSON    string
	Status         string // "pending" | "processing" | "sent" | "dlq"
	RetryCount     int
	NextRetryAt    time.Time
	CreatedAt      time.Time
}

type OutboxRepository interface {
	Enqueue(ctx context.Context, ev *OutboxEvent) error
}
