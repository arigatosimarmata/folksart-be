package domain

import (
	"context"
	"time"
)

type AuditLog struct {
	ID             string
	Timestamp      time.Time
	ActorID        string
	ActorUsername  string
	Action         string
	TargetResource string
	Severity       string
	RequestPayload string
	IPAddress      string
	PreviousHash   string
	CurrentHash    string
}

type AuditFilter struct {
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
}

type AuditUsecase interface {
	RecordAction(ctx context.Context, actorID, actorUsername, action, target, severity, ipAddress string) (*AuditLog, error)
	GetAuditTrail(ctx context.Context, severity string, limit int) ([]AuditLog, error)
	SignAndVerifyLogs(ctx context.Context) (map[string]interface{}, error)
}
