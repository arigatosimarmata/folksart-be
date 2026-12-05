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
	ID              string
	TenantID        string
	ProviderAlias   string
	Protocol        string // "oidc" | "saml"
	IssuerURL       string
	ClientID        string
	ClientSecretEnc string
	JWKSUri         string
	IsActive        bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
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
}
