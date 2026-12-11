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

const ContactChangeAlertEvent = "notification.security_alert"

type ContactChangeAlert struct {
	Channel        string `json:"channel"`
	DestinationEnc string `json:"destination_enc"`
}

type ContactAlertOutbox interface {
	NextContactAlert(ctx context.Context) (*OutboxEvent, error)
	FinishContactAlert(ctx context.Context, id, status string, retryAt time.Time) error
}

// WalletOutboxRepository supports Head-of-Line + Lease claiming for Fase 2 wallet.provision outbox events.
type WalletOutboxRepository interface {
	ClaimNextWalletEvent(ctx context.Context, workerID string, leaseDuration time.Duration) (*OutboxEvent, error)
	MarkOutboxSent(ctx context.Context, id, workerID string) error
	RetryOrDLQOutboxEvent(ctx context.Context, id, workerID string, maxRetries int, retryAt time.Time) (dlq bool, err error)
}
