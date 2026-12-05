package usecases

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type TenantUsecase struct {
	tenantRepo    domain.TenantRepository
	sessionStore  domain.SessionStore
	authZCache    domain.AuthZCache
	protectedSlug string
}

// NewTenantUsecase builds the tenant usecase. protectedSlug (default consumer tenant) can never be deleted.
func NewTenantUsecase(tenantRepo domain.TenantRepository, sessionStore domain.SessionStore, authZCache domain.AuthZCache, protectedSlug string) *TenantUsecase {
	return &TenantUsecase{
		tenantRepo:    tenantRepo,
		sessionStore:  sessionStore,
		authZCache:    authZCache,
		protectedSlug: protectedSlug,
	}
}

func (u *TenantUsecase) ListTenants(ctx context.Context, includePurging bool) ([]domain.Tenant, error) {
	return u.tenantRepo.ListTenants(ctx, includePurging)
}

func (u *TenantUsecase) UpdateTenant(ctx context.Context, tenantID, name, dataRegion string) (*domain.Tenant, error) {
	if strings.TrimSpace(name) == "" && strings.TrimSpace(dataRegion) == "" {
		return nil, fmt.Errorf("%w: name or dataRegion is required", errs.ErrValidation)
	}
	t, err := u.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if t.Status == "purging" {
		return nil, fmt.Errorf("%w: tenant has been deleted", errs.ErrConflict)
	}
	if err := u.tenantRepo.UpdateTenantProfile(ctx, tenantID, strings.TrimSpace(name), strings.TrimSpace(dataRegion)); err != nil {
		return nil, err
	}
	return u.GetTenant(ctx, tenantID)
}

// DeleteTenant soft-deletes a tenant: status becomes "purging" (data erased later by a maintenance job),
// all sessions are revoked instantly through the tenant kill-switch key, and authz epochs are bumped.
func (u *TenantUsecase) DeleteTenant(ctx context.Context, tenantID string) error {
	t, err := u.GetTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if t.Slug == u.protectedSlug {
		return fmt.Errorf("%w: the default consumer tenant cannot be deleted", errs.ErrForbidden)
	}
	if t.Status == "purging" {
		return nil
	}
	newVer, err := u.tenantRepo.UpdateTenantStatus(ctx, tenantID, "purging")
	if err != nil {
		return err
	}
	if u.sessionStore != nil {
		if err := u.sessionStore.SetTenantRevoked(ctx, tenantID, "full_tenant", "tenant deleted via API"); err != nil {
			return fmt.Errorf("%w: revoke tenant sessions: %v", errs.ErrServiceUnavailable, err)
		}
		_ = u.sessionStore.SetTenantEpoch(ctx, tenantID, newVer)
	}
	if u.authZCache != nil {
		_ = u.authZCache.PublishInvalidation(ctx, domain.InvalidationEvent{Type: "tenant_kill", ID: tenantID, Version: newVer})
	}
	return nil
}

func (u *TenantUsecase) CreateTenant(ctx context.Context, slug, name, region string, policy map[string]any) (*domain.Tenant, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" || strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: slug and name are required", errs.ErrValidation)
	}
	if existing, _ := u.tenantRepo.GetTenantBySlug(ctx, slug); existing != nil {
		return nil, fmt.Errorf("%w: tenant slug already exists", errs.ErrConflict)
	}
	policyBytes, _ := json.Marshal(policy)
	if len(policyBytes) == 0 || string(policyBytes) == "null" {
		policyBytes = []byte(`{}`)
	}
	now := time.Now().UTC()
	t := &domain.Tenant{
		ID:                 newUUIDv7String(),
		Slug:               slug,
		Name:               strings.TrimSpace(name),
		Status:             "active",
		DataRegion:         nonEmpty(region, "ap-southeast-1"),
		TenantAuthZVersion: 1,
		SecurityPolicyJSON: string(policyBytes),
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := u.tenantRepo.CreateTenant(ctx, t); err != nil {
		return nil, err
	}
	if u.sessionStore != nil {
		_ = u.sessionStore.SetTenantEpoch(ctx, t.ID, 1)
	}
	return t, nil
}

func (u *TenantUsecase) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	t, err := u.tenantRepo.GetTenantByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errs.ErrNotFound
	}
	return t, nil
}

func (u *TenantUsecase) UpdateSecurityPolicy(ctx context.Context, tenantID string, policy map[string]any) (int64, error) {
	if tenantID == "" {
		return 0, fmt.Errorf("%w: tenant_id required", errs.ErrValidation)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid policy json", errs.ErrValidation)
	}
	newVer, err := u.tenantRepo.UpdateSecurityPolicy(ctx, tenantID, string(raw))
	if err != nil {
		return 0, err
	}
	if u.sessionStore != nil {
		_ = u.sessionStore.SetTenantEpoch(ctx, tenantID, newVer)
	}
	if u.authZCache != nil {
		_ = u.authZCache.PublishInvalidation(ctx, domain.InvalidationEvent{
			Type:    "role_bump",
			ID:      tenantID,
			Version: newVer,
		})
	}
	return newVer, nil
}

func (u *TenantUsecase) UpsertOIDCProvider(ctx context.Context, tenantID, alias, issuerURL, clientID, clientSecret, jwksURI string) (*domain.TenantIDPConfig, error) {
	if tenantID == "" || alias == "" || issuerURL == "" || clientID == "" {
		return nil, fmt.Errorf("%w: tenant_id, provider_alias, issuer_url, and client_id are required", errs.ErrValidation)
	}
	cfg := &domain.TenantIDPConfig{
		ID:              newUUIDv7String(),
		TenantID:        tenantID,
		ProviderAlias:   alias,
		Protocol:        "oidc",
		IssuerURL:       issuerURL,
		ClientID:        clientID,
		ClientSecretEnc: clientSecret,
		JWKSUri:         jwksURI,
		IsActive:        true,
	}
	if err := u.tenantRepo.UpsertIDPConfig(ctx, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}
