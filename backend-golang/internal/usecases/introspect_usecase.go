package usecases

import (
	"context"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

type IntrospectUsecase struct {
	sessionStore domain.SessionStore
	sessionRepo  domain.SessionRepository
	userRepo     domain.UserRepository
	clientRepo   domain.ServiceClientRepository
	authZRepo    domain.AuthZRepository
	uow          domain.UnitOfWork
	opaqueMgr    *security.OpaqueTokenManager
	phantomJWT   *security.PhantomJWTManager
	authZ        domain.AuthZEvaluator
	warmupMode   func() bool
	sf           singleflight.Group
}

func NewIntrospectUsecase(
	sessionStore domain.SessionStore,
	sessionRepo domain.SessionRepository,
	userRepo domain.UserRepository,
	clientRepo domain.ServiceClientRepository,
	opaqueMgr *security.OpaqueTokenManager,
	phantomJWT *security.PhantomJWTManager,
	authZ domain.AuthZEvaluator,
	warmupMode func() bool,
) *IntrospectUsecase {
	return &IntrospectUsecase{
		sessionStore: sessionStore,
		sessionRepo:  sessionRepo,
		userRepo:     userRepo,
		clientRepo:   clientRepo,
		opaqueMgr:    opaqueMgr,
		phantomJWT:   phantomJWT,
		authZ:        authZ,
		warmupMode:   warmupMode,
	}
}

func (u *IntrospectUsecase) WithAuthoritativeGuard(authZRepo domain.AuthZRepository, uow domain.UnitOfWork) *IntrospectUsecase {
	u.authZRepo = authZRepo
	u.uow = uow
	return u
}

func (u *IntrospectUsecase) AuthenticateServiceClient(ctx context.Context, clientID, clientSecret, certThumbprint string) (*domain.ServiceClient, error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, errs.ErrUnauthorized
	}
	sc, err := u.clientRepo.GetByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if sc == nil || sc.Status != "active" {
		return nil, errs.ErrUnauthorized
	}
	if sc.MTLSCertThumbprint != "" && certThumbprint != "" {
		if subtle.ConstantTimeCompare([]byte(sc.MTLSCertThumbprint), []byte(certThumbprint)) == 1 {
			return sc, nil
		}
		return nil, errs.ErrUnauthorized
	}
	if clientSecret == "" {
		return nil, errs.ErrUnauthorized
	}
	hash := u.opaqueMgr.HashToken(clientSecret)
	if subtle.ConstantTimeCompare([]byte(hash), []byte(sc.SecretHashPrimary)) == 1 {
		return sc, nil
	}
	if sc.SecretHashSecondary != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(sc.SecretHashSecondary)) == 1 {
		return sc, nil
	}
	return nil, errs.ErrUnauthorized
}

// Introspect resolves an opaque Bearer token to RFC 7662 extended claims plus a 60s
// EdDSA Phantom JWT for API Gateway downstream propagation (ADR-005).
func (u *IntrospectUsecase) Introspect(ctx context.Context, rawToken string) (*domain.IntrospectionResponse, error) {
	if strings.TrimSpace(rawToken) == "" {
		return &domain.IntrospectionResponse{Active: false}, nil
	}
	if u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}

	var rec *domain.SessionCacheRecord
	candidates := u.opaqueMgr.CandidateHashes(rawToken)
	for _, h := range candidates {
		got, err := u.sessionStore.GetAccessSession(ctx, h)
		if err != nil {
			return nil, errs.ErrServiceUnavailable
		}
		if got != nil {
			rec = got
			break
		}
	}

	// Controlled read-through during Redis failover warm-up (Redis Spec Bab 4).
	if rec == nil && u.warmupMode != nil && u.warmupMode() && u.sessionRepo != nil && len(candidates) > 0 {
		v, err, _ := u.sf.Do("warmup:"+candidates[0], func() (any, error) {
			sid, createdAt, kind, exp, found, err := u.sessionRepo.LookupTokenIndex(ctx, candidates[0])
			if err != nil || !found || kind != "access" || exp.Before(time.Now().UTC()) {
				return (*domain.SessionCacheRecord)(nil), err
			}
			sess, err := u.sessionRepo.GetByIDPartitioned(ctx, sid, createdAt)
			if err != nil || sess == nil || sess.IsRevoked || sess.ExpiresAt.Before(time.Now().UTC()) {
				return (*domain.SessionCacheRecord)(nil), err
			}
			usr, err := u.userRepo.GetByID(ctx, sess.UserID)
			if err != nil || usr == nil || usr.Status != "Active" {
				return (*domain.SessionCacheRecord)(nil), err
			}
			r := buildSessionCacheRecord(sess, usr, nil, 1, exp)
			ttl := time.Until(exp)
			if ttl > 0 {
				_ = u.sessionStore.SaveAccessSession(ctx, candidates[0], r, ttl)
			}
			return &r, nil
		})
		if err != nil {
			return nil, err
		}
		if loaded, ok := v.(*domain.SessionCacheRecord); ok {
			rec = loaded
		}
	}

	if rec == nil || rec.ExpiresAt.Before(time.Now().UTC()) {
		return &domain.IntrospectionResponse{Active: false}, nil
	}

	// Instant tenant revocation check (SEC-08); fail closed on store error.
	if _, revoked, err := u.sessionStore.GetTenantRevoked(ctx, rec.TenantID); err != nil {
		return nil, fmt.Errorf("%w: tenant revocation check failed", errs.ErrServiceUnavailable)
	} else if revoked {
		return &domain.IntrospectionResponse{Active: false}, nil
	}

	if u.authZ == nil {
		return nil, fmt.Errorf("%w: authorizer unavailable", errs.ErrServiceUnavailable)
	}
	resolved, ver, err := u.authZ.ResolveScopes(ctx, rec.TenantID, rec.UserID)
	if err != nil {
		return nil, fmt.Errorf("%w: scope verification failed", errs.ErrServiceUnavailable)
	}
	if ver <= 0 {
		// Inactive/revoked membership or tenant: reject per contract with no Phantom JWT.
		return &domain.IntrospectionResponse{Active: false}, nil
	}

	authVer := ver
	var scopes []string
	if rec.IsLimitedRevoke {
		scopes = filterLimitedRevokeScopes(rec.Scopes)
	} else {
		scopes = resolved
		if scopes == nil {
			scopes = []string{}
		}
	}

	var mfaAt, coolUntil string
	if rec.MFAVerifiedAt != nil {
		mfaAt = rec.MFAVerifiedAt.UTC().Format(time.RFC3339)
	}
	if rec.CoolingOffUntil != nil {
		coolUntil = rec.CoolingOffUntil.UTC().Format(time.RFC3339)
	}

	resp := &domain.IntrospectionResponse{
		Active:          true,
		Sub:             rec.UserID,
		Tid:             rec.TenantID,
		ActorType:       rec.ActorType,
		AuthVer:         authVer,
		DeviceID:        rec.DeviceID,
		MFAVerifiedAt:   mfaAt,
		CoolingOffUntil: coolUntil,
		KYCStatus:       rec.KYCStatus,
		RiskScore:       rec.RiskScore,
		Scopes:          scopes,
		Exp:             rec.ExpiresAt.Unix(),
	}

	if u.phantomJWT != nil {
		signed, err := u.phantomJWT.Sign(security.PhantomClaims{
			TenantID:        rec.TenantID,
			ActorType:       rec.ActorType,
			AuthVersion:     authVer,
			DeviceID:        rec.DeviceID,
			MFAVerifiedAt:   mfaAt,
			CoolingOffUntil: coolUntil,
			KYCStatus:       rec.KYCStatus,
			RiskScore:       rec.RiskScore,
			Scopes:          scopes,
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: rec.UserID,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("sign phantom token: %w", err)
		}
		resp.PhantomJWT = signed
	}

	return resp, nil
}

func filterLimitedRevokeScopes(scopes []string) []string {
	allowed := make([]string, 0, 2)
	for _, s := range scopes {
		if s == "sessions:list" || s == "sessions:revoke_for_login" {
			allowed = append(allowed, s)
		}
	}
	return allowed
}

func (u *IntrospectUsecase) JWKS() map[string]any {
	if u.phantomJWT == nil {
		return map[string]any{"keys": []any{}}
	}
	return u.phantomJWT.JWKS()
}

func (u *IntrospectUsecase) runAuthoritativeClientMutation(ctx context.Context, tenantID string, fn func(txCtx context.Context) error) error {
	if u.authZRepo == nil {
		return fn(ctx)
	}
	actor, ok := ctxutil.GetActor(ctx)
	if !ok || strings.TrimSpace(actor.UserID) == "" || strings.TrimSpace(actor.TenantID) == "" {
		return fmt.Errorf("%w: authenticated tenant actor required", errs.ErrUnauthorized)
	}
	if actor.TenantID != tenantID {
		return errs.ErrForbidden
	}
	execTx := func(txCtx context.Context) error {
		state, err := u.authZRepo.LockMemberAuthZStatePrimary(txCtx, tenantID, actor.UserID, false, "")
		if err != nil {
			return fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
		}
		if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
			return errs.ErrForbidden
		}
		if (actor.AuthZTenantVersion > 0 && state.TenantVersion < actor.AuthZTenantVersion) ||
			(actor.AuthZMemberVersion > 0 && state.MemberVersion < actor.AuthZMemberVersion) {
			return fmt.Errorf("%w: unconfirmed authz version during mutation", errs.ErrServiceUnavailable)
		}
		if !bundleHasPermission(state.Permissions, "iam:service_client:manage") {
			return errs.ErrForbidden
		}
		return fn(txCtx)
	}
	if u.uow != nil {
		return u.uow.Execute(ctx, execTx)
	}
	return execTx(ctx)
}

func (u *IntrospectUsecase) CreateServiceClient(ctx context.Context, tenantID, name, thumbprint string, scopes []string) (clientID, rawSecret string, err error) {
	if tenantID == "" || name == "" {
		return "", "", fmt.Errorf("%w: tenant_id and name are required", errs.ErrValidation)
	}
	rawSecret, hash, err := u.opaqueMgr.GenerateServiceSecret()
	if err != nil {
		return "", "", err
	}
	clientID = "sc_" + strings.ReplaceAll(newUUIDv7String(), "-", "")[:20]
	err = u.runAuthoritativeClientMutation(ctx, tenantID, func(txCtx context.Context) error {
		return u.clientRepo.Create(txCtx, &domain.ServiceClient{
			ID:                 newUUIDv7String(),
			TenantID:           tenantID,
			ClientID:           clientID,
			Name:               name,
			SecretHashPrimary:  hash,
			MTLSCertThumbprint: thumbprint,
			AllowedScopes:      scopes,
			Status:             "active",
		})
	})
	if err != nil {
		return "", "", err
	}
	return clientID, rawSecret, nil
}

func (u *IntrospectUsecase) ListServiceClients(ctx context.Context, tenantID string) ([]domain.ServiceClient, error) {
	return u.clientRepo.ListByTenant(ctx, tenantID)
}

// ownedClient loads a client and hides it (404) when it belongs to another tenant (IDOR guard).
func (u *IntrospectUsecase) ownedClient(ctx context.Context, tenantID, clientID string) (*domain.ServiceClient, error) {
	sc, err := u.clientRepo.GetByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if sc == nil || sc.TenantID != tenantID {
		return nil, errs.ErrNotFound
	}
	return sc, nil
}

func (u *IntrospectUsecase) GetServiceClient(ctx context.Context, tenantID, clientID string) (*domain.ServiceClient, error) {
	return u.ownedClient(ctx, tenantID, clientID)
}

func (u *IntrospectUsecase) UpdateServiceClient(ctx context.Context, tenantID, clientID, name string, scopes []string, thumbprint string) (*domain.ServiceClient, error) {
	if strings.TrimSpace(name) == "" && scopes == nil && strings.TrimSpace(thumbprint) == "" {
		return nil, fmt.Errorf("%w: name, allowedScopes, or mtlsCertThumbprint is required", errs.ErrValidation)
	}
	var updated *domain.ServiceClient
	err := u.runAuthoritativeClientMutation(ctx, tenantID, func(txCtx context.Context) error {
		sc, err := u.ownedClient(txCtx, tenantID, clientID)
		if err != nil {
			return err
		}
		if sc.Status == "revoked" {
			return fmt.Errorf("%w: service client is revoked", errs.ErrConflict)
		}
		if err := u.clientRepo.UpdateClient(txCtx, clientID, strings.TrimSpace(name), scopes, strings.TrimSpace(thumbprint)); err != nil {
			return err
		}
		updated, err = u.ownedClient(txCtx, tenantID, clientID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (u *IntrospectUsecase) RotateServiceClientSecret(ctx context.Context, tenantID, clientID string) (string, error) {
	rawSecret, hash, err := u.opaqueMgr.GenerateServiceSecret()
	if err != nil {
		return "", err
	}
	err = u.runAuthoritativeClientMutation(ctx, tenantID, func(txCtx context.Context) error {
		if _, err := u.ownedClient(txCtx, tenantID, clientID); err != nil {
			return err
		}
		return u.clientRepo.RotateSecret(txCtx, clientID, hash)
	})
	if err != nil {
		return "", err
	}
	return rawSecret, nil
}

func (u *IntrospectUsecase) RevokeServiceClient(ctx context.Context, tenantID, clientID string) error {
	return u.runAuthoritativeClientMutation(ctx, tenantID, func(txCtx context.Context) error {
		if _, err := u.ownedClient(txCtx, tenantID, clientID); err != nil {
			return err
		}
		return u.clientRepo.Revoke(txCtx, clientID)
	})
}

// DeleteServiceClient permanently removes a client credential (prefer Revoke to keep an audit trail).
func (u *IntrospectUsecase) DeleteServiceClient(ctx context.Context, tenantID, clientID string) error {
	return u.runAuthoritativeClientMutation(ctx, tenantID, func(txCtx context.Context) error {
		if _, err := u.ownedClient(txCtx, tenantID, clientID); err != nil {
			return err
		}
		return u.clientRepo.Delete(txCtx, clientID)
	})
}
