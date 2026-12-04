package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

type txContextKey struct{}

var currentTxKey = txContextKey{}

type sqlUnitOfWork struct {
	db *sql.DB
}

// NewUnitOfWork creates a new SQL-based UnitOfWork instance
func NewUnitOfWork(db *sql.DB) domain.UnitOfWork {
	return &sqlUnitOfWork{db: db}
}

// Execute wraps operations in a database transaction with commit and rollback handling
func (u *sqlUnitOfWork) Execute(ctx context.Context, fn domain.TxFunc) error {
	log.Println("[ALERT QUERY] Initiating atomic UnitOfWork transaction boundary...")
	tx, err := u.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	txCtx := context.WithValue(ctx, currentTxKey, tx)

	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			log.Printf("[ALERT QUERY] Transaction rolled back due to panic: %v", p)
			panic(p)
		}
	}()

	if err := fn(txCtx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			log.Printf("[ALERT QUERY] Failed to rollback transaction: %v (initial error: %v)", rbErr, err)
		} else {
			log.Printf("[ALERT QUERY] Transaction successfully rolled back due to error: %v", err)
		}
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	log.Println("[ALERT QUERY] Atomic UnitOfWork transaction committed successfully.")
	return nil
}

// getTxOrDB retrieves active *sql.Tx from context if present, or falls back to *sql.DB
func getTxOrDB(ctx context.Context, db *sql.DB) queryExecutor {
	if tx, ok := ctx.Value(currentTxKey).(*sql.Tx); ok && tx != nil {
		return tx
	}
	return db
}

type queryExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}
