package repositories

import (
	"context"
	"database/sql"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlIdempotencyRepository struct {
	db *sql.DB
}

func NewIdempotencyRepository(db *sql.DB) domain.IdempotencyRepository {
	return &mysqlIdempotencyRepository{db: db}
}

func (r *mysqlIdempotencyRepository) Acquire(
	ctx context.Context, scope, idemKey, requestHash string, lockTTL time.Duration,
) (*domain.IdempotencyRecord, bool, error) {
	exec := getTxOrDB(ctx, r.db)
	now := time.Now().UTC()
	lockedUntil := now.Add(lockTTL)

	res, err := exec.ExecContext(ctx, `
		INSERT IGNORE INTO idempotency_keys (scope, idem_key, request_hash, status, locked_until, created_at)
		VALUES (?, ?, ?, 'IN_PROGRESS', ?, ?)
	`, scope, idemKey, requestHash, lockedUntil, now)
	if err != nil {
		return nil, false, err
	}
	affected, _ := res.RowsAffected()
	if affected == 1 {
		return nil, true, nil
	}

	var rec domain.IdempotencyRecord
	var respCode sql.NullInt64
	var respBody sql.NullString
	err = exec.QueryRowContext(ctx, `
		SELECT scope, idem_key, request_hash, status, response_code, response_body, locked_until, created_at
		FROM idempotency_keys WHERE scope = ? AND idem_key = ? FOR UPDATE
	`, scope, idemKey).Scan(
		&rec.Scope, &rec.IdemKey, &rec.RequestHash, &rec.Status, &respCode, &respBody, &rec.LockedUntil, &rec.CreatedAt,
	)
	if err != nil {
		return nil, false, err
	}
	if respCode.Valid {
		rec.ResponseCode = int(respCode.Int64)
	}
	rec.ResponseBody = respBody.String
	if rec.Status == "IN_PROGRESS" && !rec.LockedUntil.After(now) {
		upd, err := exec.ExecContext(ctx, `
			UPDATE idempotency_keys
			SET request_hash = ?, locked_until = ?
			WHERE scope = ? AND idem_key = ? AND status = 'IN_PROGRESS' AND locked_until <= ?
		`, requestHash, lockedUntil, scope, idemKey, now)
		if err != nil {
			return nil, false, err
		}
		if rows, _ := upd.RowsAffected(); rows == 1 {
			return nil, true, nil
		}
	}
	return &rec, false, nil
}

func (r *mysqlIdempotencyRepository) Complete(ctx context.Context, scope, idemKey string, responseCode int, responseBody string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE idempotency_keys
		SET status = 'COMPLETED', response_code = ?, response_body = ?
		WHERE scope = ? AND idem_key = ?
	`, responseCode, responseBody, scope, idemKey)
	return err
}

func (r *mysqlIdempotencyRepository) Release(ctx context.Context, scope, idemKey string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		DELETE FROM idempotency_keys
		WHERE scope = ? AND idem_key = ? AND status = 'IN_PROGRESS'
	`, scope, idemKey)
	return err
}
