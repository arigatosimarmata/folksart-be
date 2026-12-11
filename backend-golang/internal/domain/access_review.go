package domain

import (
	"context"
	"time"
)

type AccessReview struct {
	ID        string
	TenantID  string
	Name      string
	Status    string // open | completed | cancelled
	DueAt     time.Time
	CreatedAt time.Time
	Items     []AccessReviewItem
}

type AccessReviewItem struct {
	ID           string
	ReviewID     string
	MembershipID string
	UserID       string
	UserName     string
	RoleID       string
	RoleName     string
	ReviewerID   *string
	Decision     string // pending | keep | revoke
	DecidedAt    *time.Time
}

type AccessReviewRepository interface {
	ListInTenant(ctx context.Context, tenantID string) ([]AccessReview, error)
	GetByIDInTenant(ctx context.Context, tenantID, id string) (*AccessReview, error)
	CreateCampaignWithTenantRoles(ctx context.Context, rev *AccessReview) error
	GetItemInTenant(ctx context.Context, tenantID, reviewID, itemID string) (*AccessReviewItem, error)
	CertifyItemConditional(ctx context.Context, reviewID, itemID, reviewerID, decision string, decidedAt time.Time) (bool, error)
	CompleteCampaignIfAllDecided(ctx context.Context, reviewID string) (bool, error)
}
