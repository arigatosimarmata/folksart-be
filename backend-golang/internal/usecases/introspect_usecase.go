package usecases

import (
	"context"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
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

	// Instant tenant revocation check (SEC-08).
	if _, revoked, err := u.sessionStore.GetTenantRevoked(ctx, rec.TenantID); err == nil && revoked {
		return &domain.IntrospectionResponse{Active: false}, nil
	}

	scopes := rec.Scopes
	authVer := rec.AuthVersion
	if !rec.IsLimitedRevoke && u.authZ != nil {
		if resolved, ver, err := u.authZ.ResolveScopes(ctx, rec.TenantID, rec.UserID); err == nil && len(resolved) > 0 {
			scopes = resolved
			authVer = ver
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

func (u *IntrospectUsecase) JWKS() map[string]any {
	if u.phantomJWT == nil {
		return map[string]any{"keys": []any{}}
	}
	return u.phantomJWT.JWKS()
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
	err = u.clientRepo.Create(ctx, &domain.ServiceClient{
		ID:                 newUUIDv7String(),
		TenantID:           tenantID,
		ClientID:           clientID,
		Name:               name,
		SecretHashPrimary:  hash,
		MTLSCertThumbprint: thumbprint,
		AllowedScopes:      scopes,
		Status:             "active",
	})
	return clientID, rawSecret, err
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
	sc, err := u.ownedClient(ctx, tenantID, clientID)
	if err != nil {
		return nil, err
	}
	if sc.Status == "revoked" {
		return nil, fmt.Errorf("%w: service client is revoked", errs.ErrConflict)
	}
	if err := u.clientRepo.UpdateClient(ctx, clientID, strings.TrimSpace(name), scopes, strings.TrimSpace(thumbprint)); err != nil {
		return nil, err
	}
	return u.ownedClient(ctx, tenantID, clientID)
}

func (u *IntrospectUsecase) RotateServiceClientSecret(ctx context.Context, tenantID, clientID string) (string, error) {
	if _, err := u.ownedClient(ctx, tenantID, clientID); err != nil {
		return "", err
	}
	rawSecret, hash, err := u.opaqueMgr.GenerateServiceSecret()
	if err != nil {
		return "", err
	}
	if err := u.clientRepo.RotateSecret(ctx, clientID, hash); err != nil {
		return "", err
	}
	return rawSecret, nil
}

func (u *IntrospectUsecase) RevokeServiceClient(ctx context.Context, tenantID, clientID string) error {
	if _, err := u.ownedClient(ctx, tenantID, clientID); err != nil {
		return err
	}
	return u.clientRepo.Revoke(ctx, clientID)
}

// DeleteServiceClient permanently removes a client credential (prefer Revoke to keep an audit trail).
func (u *IntrospectUsecase) DeleteServiceClient(ctx context.Context, tenantID, clientID string) error {
	if _, err := u.ownedClient(ctx, tenantID, clientID); err != nil {
		return err
	}
	return u.clientRepo.Delete(ctx, clientID)
}
