package domain

import (
	"context"
	"time"
)

type SoDRule struct {
	ID              string
	TenantID        string
	RuleCode        string
	RoleAID         string
	RoleBID         string
	EnforcementMode string // "block" | "require_security_approval"
	Reason          string
	IsActive        bool
	CreatedAt       time.Time
}

type SoDRepository interface {
	ListInTenant(ctx context.Context, tenantID string) ([]SoDRule, error)
	GetByIDInTenant(ctx context.Context, tenantID, id string) (*SoDRule, error)
	Store(ctx context.Context, rule *SoDRule) error
	Update(ctx context.Context, rule *SoDRule) error
	Delete(ctx context.Context, tenantID, id string) error
	ListActiveRoleIDsForMembership(ctx context.Context, membershipID string) ([]string, error)
}
