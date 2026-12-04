package domain

import (
	"context"
	"time"
)

type AuthZRequest struct {
	TenantID     string
	UserID       string
	MembershipID string
	ActorType    string
	Action       string
	ResourceID   string
	OwnerID      string
}

type MemberAuthZState struct {
	MembershipID     string
	TenantID         string
	UserID           string
	MemberVersion    int64
	TenantVersion    int64
	TenantStatus     string
	MembershipStatus string
	RoleIDs          []string
	RoleNames        []string
	RoleVersions     map[string]int64
	Permissions      []string
	NearestJITExpiry *time.Time
}

type AuthZRepository interface {
	LoadMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string) (*MemberAuthZState, error)
	AssignRole(ctx context.Context, membershipID, roleID, source, assignedBy string, expiresAt *time.Time) error
}

type AuthZEvaluator interface {
	CheckPermission(ctx context.Context, req AuthZRequest) (allowed bool, err error)
	ResolveScopes(ctx context.Context, tenantID, userID string) ([]string, int64, error)
}
