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
	ksRepo        domain.KillSwitchRepository
	authZRepo     domain.AuthZRepository
	auditRepo     domain.AuditRepository
	uow           domain.UnitOfWork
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

func (u *TenantUsecase) WithKillSwitchDeps(
	ksRepo domain.KillSwitchRepository,
	authZRepo domain.AuthZRepository,
	auditRepo domain.AuditRepository,
	uow domain.UnitOfWork,
) *TenantUsecase {
	u.ksRepo = ksRepo
	u.authZRepo = authZRepo
	u.auditRepo = auditRepo
	u.uow = uow
	return u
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
	return u.UpsertIDPConfig(ctx, tenantID, alias, "oidc", issuerURL, clientID, clientSecret, jwksURI, "", nil)
}

func (u *TenantUsecase) UpsertIDPConfig(
	ctx context.Context,
	tenantID, alias, protocol, issuerURL, clientID, clientSecret, jwksURI, samlMetadataXML string,
	ipAllowlist []string,
) (*domain.TenantIDPConfig, error) {
	if tenantID == "" || alias == "" || issuerURL == "" || clientID == "" {
		return nil, fmt.Errorf("%w: tenant_id, provider_alias, issuer_url, and client_id are required", errs.ErrValidation)
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = "oidc"
	}
	if proto != "oidc" && proto != "saml" {
		return nil, fmt.Errorf("%w: protocol must be oidc or saml", errs.ErrValidation)
	}
	if proto == "saml" && strings.TrimSpace(samlMetadataXML) == "" {
		return nil, fmt.Errorf("%w: samlMetadataXml is required for SAML protocol", errs.ErrValidation)
	}
	var allowJSON string
	if len(ipAllowlist) > 0 {
		raw, _ := json.Marshal(ipAllowlist)
		allowJSON = string(raw)
	}
	cfg := &domain.TenantIDPConfig{
		ID:              newUUIDv7String(),
		TenantID:        tenantID,
		ProviderAlias:   alias,
		Protocol:        proto,
		IssuerURL:       issuerURL,
		ClientID:        clientID,
		ClientSecretEnc: clientSecret,
		JWKSUri:         jwksURI,
		SAMLMetadataXML: samlMetadataXML,
		IPAllowlistJSON: allowJSON,
		IsActive:        true,
	}
	if err := u.tenantRepo.UpsertIDPConfig(ctx, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (u *TenantUsecase) UpsertSCIMConfig(ctx context.Context, tenantID, providerAlias string, ipAllowlist []string) (string, *domain.TenantIDPConfig, error) {
	scimRepo, ok := u.tenantRepo.(domain.TenantSCIMRepository)
	if !ok {
		return "", nil, errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(tenantID) == "" {
		return "", nil, fmt.Errorf("%w: tenant_id required", errs.ErrValidation)
	}
	if _, err := u.GetTenant(ctx, tenantID); err != nil {
		return "", nil, err
	}
	rawToken := "fscim_v1_" + randomBase64URL(24)
	tokenHash := sha256Hex(rawToken)
	var allowJSON string
	if len(ipAllowlist) > 0 {
		raw, _ := json.Marshal(ipAllowlist)
		allowJSON = string(raw)
	}
	cfg, err := scimRepo.UpsertSCIMConfig(ctx, tenantID, nonEmpty(providerAlias, "scim"), tokenHash, allowJSON)
	if err != nil {
		return "", nil, err
	}
	return rawToken, cfg, nil
}

func (u *TenantUsecase) ListKillSwitchRequests(ctx context.Context, tenantID string) ([]domain.TenantKillSwitchRequest, error) {
	if u.ksRepo == nil {
		return []domain.TenantKillSwitchRequest{}, nil
	}
	return u.ksRepo.ListKillSwitchRequests(ctx, tenantID)
}

func (u *TenantUsecase) ExecuteOrInitiateKillSwitch(
	ctx context.Context,
	tenantID, scope, reason string,
	emergency bool,
	approveRequestID string,
) (*domain.TenantKillSwitchRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if actor.MFAVerifiedAt == nil || time.Since(*actor.MFAVerifiedAt) > stepUpMFAMaxAge {
		return nil, fmt.Errorf("%w: tenant kill-switch requires Step-Up MFA within 5 minutes", errs.ErrStepUpMFARequired)
	}
	t, err := u.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if t.Slug == u.protectedSlug {
		return nil, fmt.Errorf("%w: the default consumer tenant cannot be kill-switched", errs.ErrForbidden)
	}
	if u.ksRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}

	now := time.Now().UTC()
	approveID := strings.TrimSpace(approveRequestID)
	if approveID != "" {
		var executed *domain.TenantKillSwitchRequest
		var newVer int64
		err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
			req, err := u.ksRepo.GetKillSwitchRequest(txCtx, tenantID, approveID)
			if err != nil {
				return err
			}
			if req == nil {
				return errs.ErrNotFound
			}
			if req.InitiatorID == actor.UserID {
				return fmt.Errorf("%w: 4-eyes kill-switch requires a different approver", errs.ErrSoDViolation)
			}
			ok, err := u.ksRepo.ApproveKillSwitchConditional(txCtx, tenantID, approveID, actor.UserID, now)
			if err != nil {
				return err
			}
			if !ok {
				return errs.ErrRequestAlreadyFinalized
			}
			nextStatus := "active"
			if req.Scope == "full_tenant" {
				nextStatus = "suspended"
			}
			newVer, err = u.tenantRepo.UpdateTenantStatus(txCtx, tenantID, nextStatus)
			if err != nil {
				return err
			}
			if u.auditRepo != nil {
				_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
					ID:              newUUIDv7String(),
					TenantID:        tenantID,
					Timestamp:       now,
					ActorID:         actor.UserID,
					Action:          "tenant.killswitch.executed",
					TargetResource:  "tenant:" + tenantID,
					Severity:        "CRITICAL",
					Outcome:         "success",
					RedactedPayload: fmt.Sprintf(`{"scope":%q,"reason":%q}`, req.Scope, req.Reason),
				})
			}
			appID := actor.UserID
			req.Status = "executed"
			req.ApproverID = &appID
			req.ExecutedAt = &now
			executed = req
			return nil
		})
		if err != nil {
			return nil, err
		}
		if err := u.applyKillSwitchRedis(ctx, tenantID, executed.Scope, executed.Reason, newVer); err != nil {
			return nil, err
		}
		return executed, nil
	}

	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope != "session_only" && scope != "full_tenant" {
		return nil, fmt.Errorf("%w: scope must be session_only or full_tenant", errs.ErrValidation)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("%w: reason is required", errs.ErrValidation)
	}

	if emergency {
		if u.authZRepo != nil {
			state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, actor.TenantID, actor.UserID)
			if err != nil || state == nil || !hasAnyPerm(toPermSet(state.Permissions), "platform:breakglass:execute") {
				return nil, fmt.Errorf("%w: emergency kill-switch requires platform:breakglass:execute", errs.ErrForbidden)
			}
		}
		req := &domain.TenantKillSwitchRequest{
			ID:          newUUIDv7String(),
			TenantID:    tenantID,
			Scope:       scope,
			Reason:      reason,
			Emergency:   true,
			InitiatorID: actor.UserID,
			ApproverID:  &actor.UserID,
			Status:      "executed",
			CreatedAt:   now,
			ExecutedAt:  &now,
		}
		var newVer int64
		err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
			if err := u.ksRepo.CreateKillSwitchRequest(txCtx, req); err != nil {
				return err
			}
			nextStatus := "active"
			if scope == "full_tenant" {
				nextStatus = "suspended"
			}
			var sErr error
			newVer, sErr = u.tenantRepo.UpdateTenantStatus(txCtx, tenantID, nextStatus)
			if sErr != nil {
				return sErr
			}
			if u.auditRepo != nil {
				_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
					ID:              newUUIDv7String(),
					TenantID:        tenantID,
					Timestamp:       now,
					ActorID:         actor.UserID,
					Action:          "tenant.killswitch.emergency_executed",
					TargetResource:  "tenant:" + tenantID,
					Severity:        "CRITICAL",
					Outcome:         "success",
					RedactedPayload: fmt.Sprintf(`{"scope":%q,"reason":%q}`, scope, reason),
				})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if err := u.applyKillSwitchRedis(ctx, tenantID, scope, reason, newVer); err != nil {
			return nil, err
		}
		return req, nil
	}

	req := &domain.TenantKillSwitchRequest{
		ID:          newUUIDv7String(),
		TenantID:    tenantID,
		Scope:       scope,
		Reason:      reason,
		Emergency:   false,
		InitiatorID: actor.UserID,
		Status:      "pending",
		CreatedAt:   now,
	}
	if err := u.ksRepo.CreateKillSwitchRequest(ctx, req); err != nil {
		return nil, err
	}
	return req, nil
}

func (u *TenantUsecase) applyKillSwitchRedis(ctx context.Context, tenantID, scope, reason string, newVer int64) error {
	if u.sessionStore != nil {
		if err := u.sessionStore.SetTenantRevoked(ctx, tenantID, scope, reason); err != nil {
			return fmt.Errorf("%w: revoke tenant sessions: %v", errs.ErrServiceUnavailable, err)
		}
		_ = u.sessionStore.SetTenantEpoch(ctx, tenantID, newVer)
	}
	if u.authZCache != nil {
		_ = u.authZCache.PublishInvalidation(ctx, domain.InvalidationEvent{Type: "tenant_kill", ID: tenantID, Version: newVer})
	}
	return nil
}
