package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type AuditLog struct {
	ID              string
	TenantID        string
	PartitionSeq    uint64
	Timestamp       time.Time
	ActorID         string
	ActorUsername   string
	Action          string
	TargetResource  string
	Severity        string
	Outcome         string
	TraceID         string
	RedactedPayload string
	RequestPayload  string
	IPAddress       string
	PreviousHash    string
	CurrentHash     string
}

type AuditFilter struct {
	TenantID  string
	Severity  string
	ActorID   string
	StartDate *time.Time
	EndDate   *time.Time
	Limit     int
	Offset    int
}

type AuditRepository interface {
	Store(ctx context.Context, log *AuditLog) error
	List(ctx context.Context, filter AuditFilter) ([]AuditLog, error)
	GetLatestLog(ctx context.Context) (*AuditLog, error)
	GetLatestLogInTenant(ctx context.Context, tenantID string) (*AuditLog, error)
}

type AuditUsecase interface {
	RecordAction(ctx context.Context, actorID, actorUsername, action, target, severity, ipAddress string) (*AuditLog, error)
	GetAuditTrail(ctx context.Context, severity string, limit int) ([]AuditLog, error)
	SignAndVerifyLogs(ctx context.Context) (map[string]interface{}, error)
}

// NormalizeAuditSeverity maps legacy/external severity strings into the partitioned audit_logs ENUM.
func NormalizeAuditSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT":
		return "CRITICAL"
	case "WARN", "WARNING", "MEDIUM", "HIGH":
		return "WARN"
	default:
		return "INFO"
	}
}

// ComputeAuditRecordHash derives a deterministic SHA-256 chain digest without static secrets.
func ComputeAuditRecordHash(l *AuditLog) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(
		"%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s",
		l.PreviousHash,
		l.TenantID,
		l.PartitionSeq,
		l.ID,
		l.ActorID,
		l.Action,
		l.TargetResource,
		NormalizeAuditSeverity(l.Severity),
		l.Outcome,
		l.IPAddress,
		l.Timestamp.UTC().Format(time.RFC3339Nano),
	)))
	return hex.EncodeToString(sum[:])
}
