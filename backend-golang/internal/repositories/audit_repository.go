package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const (
	auditSelectColumns = "id, created_at, partition_seq, record_hash, trace_id, outcome, source_ip, tenant_id, actor_id, action, target_resource, severity, CAST(redacted_payload AS CHAR)"
	defaultGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

type mysqlAuditRepository struct {
	db *sql.DB
}

// NewAuditRepository initializes a MySQL-backed AuditRepository aligned with partitioned audit_logs.
func NewAuditRepository(db *sql.DB) domain.AuditRepository {
	return &mysqlAuditRepository{db: db}
}

func (r *mysqlAuditRepository) GetLatestLog(ctx context.Context) (*domain.AuditLog, error) {
	return r.GetLatestLogInTenant(ctx, "")
}

func (r *mysqlAuditRepository) GetLatestLogInTenant(ctx context.Context, tenantID string) (*domain.AuditLog, error) {
	var row *sql.Row
	exec := getTxOrDB(ctx, r.db)
	if tenantID != "" {
		query := fmt.Sprintf("SELECT %s FROM audit_logs WHERE tenant_id = ? ORDER BY created_at DESC, partition_seq DESC LIMIT 1", auditSelectColumns)
		row = exec.QueryRowContext(ctx, query, tenantID)
	} else {
		query := fmt.Sprintf("SELECT %s FROM audit_logs ORDER BY created_at DESC, partition_seq DESC LIMIT 1", auditSelectColumns)
		row = exec.QueryRowContext(ctx, query)
	}
	return scanAuditLogRow(row)
}

func (r *mysqlAuditRepository) Store(ctx context.Context, l *domain.AuditLog) error {
	exec := getTxOrDB(ctx, r.db)
	ts := l.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	l.Timestamp = ts
	if l.Outcome == "" {
		l.Outcome = "success"
	}
	if l.TraceID == "" {
		l.TraceID = l.ID
	}
	if l.IPAddress == "" {
		l.IPAddress = "0.0.0.0"
	}
	severity := domain.NormalizeAuditSeverity(l.Severity)
	l.Severity = severity

	monthStart := time.Date(ts.Year(), ts.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthEnd := monthStart.AddDate(0, 1, 0)

	if l.PartitionSeq == 0 {
		var maxSeq sql.NullInt64
		if err := exec.QueryRowContext(ctx, `
			SELECT MAX(partition_seq) FROM audit_logs WHERE created_at >= ? AND created_at < ?
		`, monthStart, monthEnd).Scan(&maxSeq); err != nil {
			return fmt.Errorf("failed to query next partition_seq: %w", err)
		}
		l.PartitionSeq = uint64(maxSeq.Int64 + 1)
	}

	if l.PreviousHash == "" {
		var prev sql.NullString
		err := exec.QueryRowContext(ctx, `
			SELECT record_hash FROM audit_logs
			WHERE created_at >= ? AND created_at < ?
			ORDER BY partition_seq DESC LIMIT 1
		`, monthStart, monthEnd).Scan(&prev)
		if err == nil && prev.Valid && prev.String != "" {
			l.PreviousHash = prev.String
		} else {
			l.PreviousHash = defaultGenesisHash
		}
	}

	redactedJSON := buildRedactedAuditJSON(l.RedactedPayload, l.RequestPayload)
	l.RedactedPayload = redactedJSON

	if l.CurrentHash == "" {
		l.CurrentHash = domain.ComputeAuditRecordHash(l)
	}

	_, err := exec.ExecContext(ctx, `
		INSERT INTO audit_logs (
			id, created_at, partition_seq, record_hash, trace_id, outcome,
			source_ip, tenant_id, actor_id, action, target_resource, severity, redacted_payload
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, l.ID, ts, l.PartitionSeq, l.CurrentHash, l.TraceID, l.Outcome, l.IPAddress, l.TenantID, l.ActorID, l.Action, l.TargetResource, severity, redactedJSON)
	if err != nil {
		return fmt.Errorf("failed to store audit log: %w", err)
	}
	return nil
}

func (r *mysqlAuditRepository) List(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditLog, error) {
	query := fmt.Sprintf("SELECT %s FROM audit_logs WHERE (1 = 1)", auditSelectColumns)
	var args []any

	if filter.TenantID != "" {
		query += " AND tenant_id = ?"
		args = append(args, filter.TenantID)
	}
	if filter.Severity != "" {
		query += " AND severity = ?"
		args = append(args, domain.NormalizeAuditSeverity(filter.Severity))
	}
	if filter.ActorID != "" {
		query += " AND actor_id = ?"
		args = append(args, filter.ActorID)
	}
	if filter.StartDate != nil {
		query += " AND created_at >= ?"
		args = append(args, filter.StartDate.UTC())
	}
	if filter.EndDate != nil {
		query += " AND created_at <= ?"
		args = append(args, filter.EndDate.UTC())
	}

	query += " ORDER BY created_at DESC, partition_seq DESC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			query += " OFFSET ?"
			args = append(args, filter.Offset)
		}
	}

	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]domain.AuditLog, 0)
	for rows.Next() {
		var l domain.AuditLog
		var redacted sql.NullString
		err := rows.Scan(
			&l.ID, &l.Timestamp, &l.PartitionSeq, &l.CurrentHash, &l.TraceID, &l.Outcome,
			&l.IPAddress, &l.TenantID, &l.ActorID, &l.Action, &l.TargetResource, &l.Severity, &redacted,
		)
		if err != nil {
			continue
		}
		l.RedactedPayload = redacted.String
		l.RequestPayload = redacted.String
		if l.ActorUsername == "" {
			l.ActorUsername = l.ActorID
		}
		logs = append(logs, l)
	}
	return logs, nil
}

func scanAuditLogRow(row *sql.Row) (*domain.AuditLog, error) {
	var l domain.AuditLog
	var redacted sql.NullString
	err := row.Scan(
		&l.ID, &l.Timestamp, &l.PartitionSeq, &l.CurrentHash, &l.TraceID, &l.Outcome,
		&l.IPAddress, &l.TenantID, &l.ActorID, &l.Action, &l.TargetResource, &l.Severity, &redacted,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get latest audit log: %w", err)
	}
	l.RedactedPayload = redacted.String
	l.RequestPayload = redacted.String
	l.ActorUsername = l.ActorID
	return &l, nil
}

func buildRedactedAuditJSON(redactedRaw, reqPayload string) string {
	src := strings.TrimSpace(redactedRaw)
	if src == "" {
		src = strings.TrimSpace(reqPayload)
	}
	if src == "" {
		return "{}"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(src), &m); err != nil {
		b, _ := json.Marshal(map[string]any{"summary": src})
		return string(b)
	}
	redactMapKeys(m)
	b, _ := json.Marshal(m)
	return string(b)
}

func redactMapKeys(m map[string]any) {
	for k, v := range m {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "token") || strings.Contains(lk, "otp") ||
			strings.Contains(lk, "email") || strings.Contains(lk, "phone") ||
			strings.Contains(lk, "authorization") {
			m[k] = "[REDACTED]"
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			redactMapKeys(sub)
		}
	}
}
