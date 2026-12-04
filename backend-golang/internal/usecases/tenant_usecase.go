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
	tenantRepo   domain.TenantRepository
	sessionStore domain.SessionStore
	authZCache   domain.AuthZCache
}

func NewTenantUsecase(tenantRepo domain.TenantRepository, sessionStore domain.SessionStore, authZCache domain.AuthZCache) *TenantUsecase {
	return &TenantUsecase{
		tenantRepo:   tenantRepo,
		sessionStore: sessionStore,
		authZCache:   authZCache,
	}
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
