package repositories

import (
	"context"
	"database/sql"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlOutboxRepository struct {
	db *sql.DB
}

func NewOutboxRepository(db *sql.DB) domain.OutboxRepository {
	return &mysqlOutboxRepository{db: db}
}

func (r *mysqlOutboxRepository) Enqueue(ctx context.Context, ev *domain.OutboxEvent) error {
	exec := getTxOrDB(ctx, r.db)
	if ev.ID == "" {
		v7, _ := uuid.NewV7()
		ev.ID = v7.String()
	}
	if ev.AggregateSeq == 0 {
		var maxSeq sql.NullInt64
		if err := exec.QueryRowContext(ctx, `
			SELECT MAX(aggregate_seq) FROM outbox_events WHERE aggregate_id = ?
		`, ev.AggregateID).Scan(&maxSeq); err == nil && maxSeq.Valid {
			ev.AggregateSeq = uint64(maxSeq.Int64) + 1
		} else {
			ev.AggregateSeq = 1
		}
	}
	now := time.Now().UTC()
	if ev.NextRetryAt.IsZero() {
		ev.NextRetryAt = now
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = now
	}
	_, err := exec.ExecContext(ctx, `
		INSERT INTO outbox_events (
			id, tenant_id, aggregate_id, aggregate_seq, event_type, idempotency_key,
			payload, status, retry_count, next_retry_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
	`, ev.ID, ev.TenantID, ev.AggregateID, ev.AggregateSeq, ev.EventType, ev.IdempotencyKey,
		ev.PayloadJSON, ev.NextRetryAt.UTC(), ev.CreatedAt.UTC())
	return err
}
