package repositories

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const (
	auditColumns     = "id, actor_id, actor_username, action, target_resource, severity, request_payload, ip_address, previous_hash, current_hash, created_at"
	defaultGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

type mysqlAuditRepository struct {
	db        *sql.DB
	hmacSecret []byte
}

// NewAuditRepository initializes a MySQL-backed AuditRepository with HMAC hash chain verification
func NewAuditRepository(db *sql.DB) domain.AuditRepository {
	return &mysqlAuditRepository{
		db:        db,
		hmacSecret: []byte("folksart-audit-chain-tamper-secret-key-2026"),
	}
}

func (r *mysqlAuditRepository) GetLatestLog(ctx context.Context) (*domain.AuditLog, error) {
	query := fmt.Sprintf("SELECT %s FROM audit_logs ORDER BY created_at DESC LIMIT 1", auditColumns)
	var l domain.AuditLog
	var payload sql.NullString

	err := r.db.QueryRowContext(ctx, query).Scan(
		&l.ID, &l.ActorID, &l.ActorUsername, &l.Action, &l.TargetResource,
		&l.Severity, &payload, &l.IPAddress, &l.PreviousHash, &l.CurrentHash, &l.Timestamp,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get latest audit log: %w", err)
	}

	l.RequestPayload = payload.String
	return &l, nil
}

func (r *mysqlAuditRepository) Store(ctx context.Context, l *domain.AuditLog) error {
	log.Printf("[ALERT QUERY] APPEND into audit_logs (Action: %s, Severity: %s, Actor: %s)", l.Action, l.Severity, l.ActorUsername)
	
	if l.PreviousHash == "" {
		latest, err := r.GetLatestLog(ctx)
		if err == nil && latest != nil {
			l.PreviousHash = latest.CurrentHash
		} else {
			l.PreviousHash = defaultGenesisHash
		}
	}

	if l.CurrentHash == "" {
		l.CurrentHash = r.computeHash(l)
	}

	query := `INSERT INTO audit_logs (id, actor_id, actor_username, action, target_resource, severity, request_payload, ip_address, previous_hash, current_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		l.ID, l.ActorID, l.ActorUsername, l.Action, l.TargetResource,
		l.Severity, l.RequestPayload, l.IPAddress, l.PreviousHash, l.CurrentHash, l.Timestamp,
	)
	if err != nil {
		return fmt.Errorf("failed to store audit log: %w", err)
	}
	return nil
}

func (r *mysqlAuditRepository) computeHash(l *domain.AuditLog) string {
	h := hmac.New(sha256.New, r.hmacSecret)
	content := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s",
		l.ID, l.ActorID, l.Action, l.TargetResource, l.Severity, l.IPAddress, l.PreviousHash, l.Timestamp.Format("2006-01-02 15:04:05"),
	)
	h.Write([]byte(content))
	return hex.EncodeToString(h.Sum(nil))
}

func (r *mysqlAuditRepository) List(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditLog, error) {
	query := fmt.Sprintf("SELECT %s FROM audit_logs WHERE (1 = 1)", auditColumns)
	var args []any

	if filter.Severity != "" {
		query += " AND severity = ?"
		args = append(args, filter.Severity)
	}
	if filter.ActorID != "" {
		query += " AND actor_id = ?"
		args = append(args, filter.ActorID)
	}
	if filter.StartDate != nil {
		query += " AND created_at >= ?"
		args = append(args, filter.StartDate)
	}
	if filter.EndDate != nil {
		query += " AND created_at <= ?"
		args = append(args, filter.EndDate)
	}

	query += " ORDER BY created_at DESC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]domain.AuditLog, 0)
	for rows.Next() {
		var l domain.AuditLog
		var payload sql.NullString
		err := rows.Scan(
			&l.ID, &l.ActorID, &l.ActorUsername, &l.Action, &l.TargetResource,
			&l.Severity, &payload, &l.IPAddress, &l.PreviousHash, &l.CurrentHash, &l.Timestamp,
		)
		if err == nil {
			l.RequestPayload = payload.String
			logs = append(logs, l)
		}
	}

	return logs, nil
}
