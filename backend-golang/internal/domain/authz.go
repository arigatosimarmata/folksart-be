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
	Action        string
	ResourceID    string
	OwnerID       string
	Authoritative bool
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

type TenantEpochState struct {
	TenantID      string
	TenantVersion int64
	Status        string
}

type MemberEpochState struct {
	MembershipID  string
	TenantID      string
	UserID        string
	MemberVersion int64
	Status        string
}

type AuthZRepository interface {
	LoadMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string) (*MemberAuthZState, error)
	LockMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string, lockTenantForUpdate bool, targetMembershipID string) (*MemberAuthZState, error)
	ListAuthZEpochsPrimary(ctx context.Context) ([]TenantEpochState, []MemberEpochState, error)
	BumpTenantAuthZVersion(ctx context.Context, tenantID string) (int64, error)
	AssignRole(ctx context.Context, membershipID, roleID, source, assignedBy string, expiresAt *time.Time) error
}

type AuthZEvaluator interface {
	CheckPermission(ctx context.Context, req AuthZRequest) (allowed bool, err error)
	ResolveScopes(ctx context.Context, tenantID, userID string) ([]string, int64, error)
}

// AuthoritativeAuthZEvaluator bypasses distributed cache and returns MySQL Primary versions.
type AuthoritativeAuthZEvaluator interface {
	CheckPermissionAuthoritative(ctx context.Context, req AuthZRequest) (allowed bool, tenantVer, memberVer int64, err error)
	ResolveScopesAuthoritative(ctx context.Context, tenantID, userID string) ([]string, int64, error)
}
