package domain

import (
	"context"
	"time"
)

type SupportRecoveryRequest struct {
	ID             string
	TenantID       string
	TargetUserID   string
	MakerAdminID   string
	CheckerAdminID *string
	EvidenceRef    string
	Reason         string
	Status         string // pending | approved | rejected
	CreatedAt      time.Time
	DecidedAt      *time.Time
}

type SupportRecoveryRepository interface {
	ListInTenant(ctx context.Context, tenantID string) ([]SupportRecoveryRequest, error)
	GetByIDInTenant(ctx context.Context, tenantID, id string) (*SupportRecoveryRequest, error)
	Create(ctx context.Context, req *SupportRecoveryRequest) error
	DecideConditional(ctx context.Context, tenantID, id, checkerID, status string, decidedAt time.Time) (bool, error)
}
