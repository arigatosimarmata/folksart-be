package repositories

import (
	"context"
	"database/sql"
	"log"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlOutboxRepository struct {
	db *sql.DB
}

func NewOutboxRepository(db *sql.DB) *mysqlOutboxRepository {
	return &mysqlOutboxRepository{db: db}
}

func (r *mysqlOutboxRepository) NextContactAlert(ctx context.Context) (*domain.OutboxEvent, error) {
	var event domain.OutboxEvent
	err := r.db.QueryRowContext(ctx, `
		SELECT id, aggregate_id, idempotency_key, payload, retry_count FROM outbox_events
		WHERE event_type = ? AND status = 'pending' AND next_retry_at <= UTC_TIMESTAMP(6)
		ORDER BY next_retry_at, id LIMIT 1
	`, domain.ContactChangeAlertEvent).Scan(&event.ID, &event.AggregateID, &event.IdempotencyKey, &event.PayloadJSON, &event.RetryCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &event, err
}

func (r *mysqlOutboxRepository) FinishContactAlert(ctx context.Context, id, status string, retryAt time.Time) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE outbox_events SET status = ?, retry_count = retry_count + IF(? = 'sent', 0, 1), next_retry_at = ?
		WHERE id = ? AND event_type = ? AND status = 'pending'
	`, status, status, retryAt.UTC(), id, domain.ContactChangeAlertEvent)
	return err
}

// ClaimNextWalletEvent claims the lowest uncompleted aggregate_seq event per aggregate_id (Head-of-Line + Lease).
func (r *mysqlOutboxRepository) ClaimNextWalletEvent(ctx context.Context, workerID string, leaseDuration time.Duration) (*domain.OutboxEvent, error) {
	var event domain.OutboxEvent
	err := r.db.QueryRowContext(ctx, `
		SELECT o.id, o.tenant_id, o.aggregate_id, o.aggregate_seq, o.event_type, o.idempotency_key, CAST(o.payload AS CHAR), o.retry_count
		FROM outbox_events o
		WHERE o.event_type = 'wallet.provision'
		  AND (o.status = 'pending' OR (o.status = 'processing' AND o.locked_until <= UTC_TIMESTAMP(6)))
		  AND o.next_retry_at <= UTC_TIMESTAMP(6)
		  AND NOT EXISTS (
			SELECT 1 FROM outbox_events prev
			WHERE prev.aggregate_id = o.aggregate_id
			  AND prev.aggregate_seq < o.aggregate_seq
			  AND prev.status <> 'sent'
		  )
		ORDER BY o.next_retry_at ASC, o.aggregate_seq ASC, o.id ASC
		LIMIT 1
	`).Scan(&event.ID, &event.TenantID, &event.AggregateID, &event.AggregateSeq, &event.EventType, &event.IdempotencyKey, &event.PayloadJSON, &event.RetryCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	leaseUntil := time.Now().UTC().Add(leaseDuration)
	res, err := r.db.ExecContext(ctx, `
		UPDATE outbox_events
		SET status = 'processing', locked_by = ?, locked_until = ?
		WHERE id = ? AND (status = 'pending' OR (status = 'processing' AND locked_until <= UTC_TIMESTAMP(6)))
	`, workerID, leaseUntil, event.ID)
	if err != nil {
		return nil, err
	}
	affected, _ := res.RowsAffected()
	if affected != 1 {
		return nil, nil
	}
	event.Status = "processing"
	return &event, nil
}

func (r *mysqlOutboxRepository) MarkOutboxSent(ctx context.Context, id, workerID string) error {
	log.Printf("[ALERT QUERY] UPDATE outbox_events status=sent id=%s", id)
	_, err := r.db.ExecContext(ctx, `
		UPDATE outbox_events SET status = 'sent', locked_by = NULL, locked_until = NULL
		WHERE id = ? AND locked_by = ?
	`, id, workerID)
	return err
}

func (r *mysqlOutboxRepository) RetryOrDLQOutboxEvent(ctx context.Context, id, workerID string, maxRetries int, retryAt time.Time) (bool, error) {
	var curRetry int
	if err := r.db.QueryRowContext(ctx, `SELECT retry_count FROM outbox_events WHERE id = ?`, id).Scan(&curRetry); err != nil {
		return false, err
	}
	nextStatus := "pending"
	dlq := false
	if curRetry+1 >= maxRetries {
		nextStatus = "dlq"
		dlq = true
	}
	log.Printf("[ALERT QUERY] UPDATE outbox_events status=%s id=%s", nextStatus, id)
	_, err := r.db.ExecContext(ctx, `
		UPDATE outbox_events
		SET status = ?, retry_count = retry_count + 1, next_retry_at = ?, locked_by = NULL, locked_until = NULL
		WHERE id = ? AND locked_by = ?
	`, nextStatus, retryAt.UTC(), id, workerID)
	return dlq, err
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
