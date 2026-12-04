package domain

import (
	"context"
	"time"
)

type AccessRequest struct {
	ID            string
	UserID        string
	UserName      string
	RoleID        string
	RoleName      string
	Reason        string
	DurationHours int
	Status        string // pending, approved, rejected, expired, revoked
	CurrentStep   string
	RequestedAt   time.Time
	ExpiresAt     *time.Time
	Approvals     []AccessRequestApproval
}

type AccessRequestApproval struct {
	ID          string
	RequestID   string
	ApproverID  string
	ApproverName string
	StepName    string
	Decision    string // approved, rejected
	Note        string
	ReviewedAt  time.Time
}

type AccessRequestRepository interface {
	GetByID(ctx context.Context, id string) (*AccessRequest, error)
	List(ctx context.Context, status, userID string) ([]AccessRequest, error)
	Store(ctx context.Context, req *AccessRequest) error
	UpdateStatus(ctx context.Context, id, status, currentStep string) error
	AddApproval(ctx context.Context, approval *AccessRequestApproval) error
}

type AccessRequestUsecase interface {
	SubmitRequest(ctx context.Context, req AccessRequest) (*AccessRequest, error)
	ListRequests(ctx context.Context, status string) ([]AccessRequest, error)
	ApproveRequest(ctx context.Context, id, operator, note string) (*AccessRequest, error)
	RejectRequest(ctx context.Context, id, operator, reason string) (*AccessRequest, error)
}
