package domain

import (
	"context"
	"time"
)

type AccessRequest struct {
	ID                    string
	TenantID              string
	RequesterMembershipID string
	UserID                string
	UserName              string
	RoleID                string
	RoleName              string
	DelegateApproverID    *string
	MultiStage            bool
	IdempotencyKey        string
	Reason                string
	DurationHours         int
	Status                string // pending, approved, rejected, expired, revoked
	CurrentStep           string // l1_manager, l2_security, completed
	RequestedAt           time.Time
	ExpiresAt             *time.Time
	FinalizedAt           *time.Time
	Approvals             []AccessRequestApproval
}

type AccessRequestApproval struct {
	ID           string
	RequestID    string
	ApproverID   string
	ApproverName string
	StepName     string // l1_manager, l2_security
	Decision     string // approved, rejected
	Note         string
	ReviewedAt   time.Time
}

type AccessRequestRepository interface {
	GetByIDInTenant(ctx context.Context, tenantID, id string) (*AccessRequest, error)
	GetByIdempotencyKey(ctx context.Context, tenantID, idempotencyKey string) (*AccessRequest, error)
	ListInTenant(ctx context.Context, tenantID, status, requesterMembershipID string) ([]AccessRequest, error)
	Store(ctx context.Context, req *AccessRequest) error
	FinalizeStatusConditional(ctx context.Context, tenantID, id, newStatus, currentStep string, expiresAt *time.Time, finalizedAt time.Time) (bool, error)
	AddApproval(ctx context.Context, approval *AccessRequestApproval) error
}

// AccessRequestPhase3Repository provides multi-stage L1->L2 transition, leave delegation, and expiry sweeping.
type AccessRequestPhase3Repository interface {
	AdvanceStepConditional(ctx context.Context, tenantID, id, expectedStep, nextStep string) (bool, error)
	SetDelegateApprover(ctx context.Context, tenantID, id, delegateApproverID string) (bool, error)
	ExpireOverdueJITAssignments(ctx context.Context, now time.Time) (int64, error)
}

type AccessRequestUsecase interface {
	SubmitRequest(ctx context.Context, req AccessRequest, idempotencyKey string) (*AccessRequest, error)
	ListRequests(ctx context.Context, status string) ([]AccessRequest, error)
	ApproveRequest(ctx context.Context, id, idempotencyKey, note string) (*AccessRequest, error)
	RejectRequest(ctx context.Context, id, idempotencyKey, reason string) (*AccessRequest, error)
}

// AccessRequestPhase3Usecase covers Fase 3 delegation and scheduled JIT expiry.
type AccessRequestPhase3Usecase interface {
	DelegateRequest(ctx context.Context, id, delegateApproverID string) (*AccessRequest, error)
	ExpireOverdueJIT(ctx context.Context) (int64, error)
}
