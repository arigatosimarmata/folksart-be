package domain

import (
	"context"
	"time"
)

type Tenant struct {
	ID                 string
	Slug               string
	Name               string
	Status             string // "active" | "suspended" | "purging"
	DataRegion         string
	TenantAuthZVersion int64
	SecurityPolicyJSON string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

type TenantIDPConfig struct {
	ID                string
	TenantID          string
	ProviderAlias     string
	Protocol          string // "oidc" | "saml"
	IssuerURL         string
	ClientID          string
	ClientSecretEnc   string
	JWKSUri           string
	SAMLMetadataXML   string
	SCIMTokenHash     string
	SCIMTokenPrevHash string
	IPAllowlistJSON   string
	IsActive          bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type TenantMembership struct {
	ID           string
	TenantID     string
	UserID       string
	AuthZVersion int64
	Status       string // "active" | "suspended" | "offboarded"
	Department   string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type TenantKillSwitchRequest struct {
	ID          string
	TenantID    string
	Scope       string // "session_only" | "full_tenant"
	Reason      string
	Emergency   bool
	InitiatorID string
	ApproverID  *string
	Status      string // "pending" | "executed" | "rejected"
	CreatedAt   time.Time
	ExecutedAt  *time.Time
}

type TenantRepository interface {
	CreateTenant(ctx context.Context, t *Tenant) error
	GetTenantByID(ctx context.Context, id string) (*Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (*Tenant, error)
	UpdateSecurityPolicy(ctx context.Context, tenantID, policyJSON string) (newVersion int64, err error)
	UpdateTenantStatus(ctx context.Context, tenantID, status string) (newVersion int64, err error)
	UpdateTenantProfile(ctx context.Context, tenantID, name, dataRegion string) error
	ListTenants(ctx context.Context, includePurging bool) ([]Tenant, error)

	GetIDPConfig(ctx context.Context, tenantID, providerAlias string) (*TenantIDPConfig, error)
	UpsertIDPConfig(ctx context.Context, cfg *TenantIDPConfig) error

	CreateMembership(ctx context.Context, m *TenantMembership) error
	GetMembership(ctx context.Context, tenantID, userID string) (*TenantMembership, error)
	BumpMembershipAuthZVersion(ctx context.Context, membershipID string) (int64, error)
	UpdateMembershipStatusAndBumpEpoch(ctx context.Context, membershipID, status, department string) (int64, error)
}

// TenantSCIMRepository manages Fase 3 SCIM bearer token rotation and IP allowlist lookup.
type TenantSCIMRepository interface {
	UpsertSCIMConfig(ctx context.Context, tenantID, providerAlias, newTokenHash, ipAllowlistJSON string) (*TenantIDPConfig, error)
	FindIDPConfigBySCIMTokenHash(ctx context.Context, tokenHash string) (*TenantIDPConfig, error)
}

// KillSwitchRepository persists Fase 3 4-eyes tenant kill-switch requests.
type KillSwitchRepository interface {
	CreateKillSwitchRequest(ctx context.Context, req *TenantKillSwitchRequest) error
	GetKillSwitchRequest(ctx context.Context, tenantID, id string) (*TenantKillSwitchRequest, error)
	ListKillSwitchRequests(ctx context.Context, tenantID string) ([]TenantKillSwitchRequest, error)
	ApproveKillSwitchConditional(ctx context.Context, tenantID, id, approverID string, executedAt time.Time) (bool, error)
}

// SCIMRepository provides Fase 3 workforce directory queries and SCIM-role removal.
type SCIMRepository interface {
	ListWorkforceUsersInTenant(ctx context.Context, tenantID string, limit, offset int) ([]IAMUser, int, error)
	GetWorkforceUserInTenant(ctx context.Context, tenantID, userID string) (*IAMUser, *TenantMembership, error)
	DeleteSCIMRolesForMembership(ctx context.Context, membershipID string, offboardAll bool) error
}
