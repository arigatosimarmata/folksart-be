package usecases

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type SSOUsecase struct {
	secCfg        config.SecurityConfig
	tenantRepo    domain.TenantRepository
	userRepo      domain.UserRepository
	sessionRepo   domain.SessionRepository
	authZRepo     domain.AuthZRepository
	uow           domain.UnitOfWork
	sessionStore  domain.SessionStore
	oidcClient    domain.OIDCClient
	opaqueMgr     *security.OpaqueTokenManager
	kms           security.KMSProvider
	blindIndexKey []byte
	authZ         domain.AuthZEvaluator
}

func NewSSOUsecase(
	secCfg config.SecurityConfig,
	tenantRepo domain.TenantRepository,
	userRepo domain.UserRepository,
	sessionRepo domain.SessionRepository,
	authZRepo domain.AuthZRepository,
	uow domain.UnitOfWork,
	sessionStore domain.SessionStore,
	oidcClient domain.OIDCClient,
	opaqueMgr *security.OpaqueTokenManager,
	kms security.KMSProvider,
	blindIndexKey []byte,
	authZ domain.AuthZEvaluator,
) *SSOUsecase {
	return &SSOUsecase{
		secCfg:        secCfg,
		tenantRepo:    tenantRepo,
		userRepo:      userRepo,
		sessionRepo:   sessionRepo,
		authZRepo:     authZRepo,
		uow:           uow,
		sessionStore:  sessionStore,
		oidcClient:    oidcClient,
		opaqueMgr:     opaqueMgr,
		kms:           kms,
		blindIndexKey: blindIndexKey,
		authZ:         authZ,
	}
}

type oidcStatePayload struct {
	TenantID      string `json:"tenant_id"`
	Provider      string `json:"provider"`
	CodeVerifier  string `json:"code_verifier"`
	RedirectURI   string `json:"redirect_uri"`
	Nonce         string `json:"nonce"`
	SAMLRequestID string `json:"saml_request_id,omitempty"`
}

func (u *SSOUsecase) Authorize(ctx context.Context, tenantSlug, providerAlias, redirectURI, samlACS string) (*domain.OIDCAuthorizationURL, error) {
	if u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	tenant, err := u.tenantRepo.GetTenantBySlug(ctx, nonEmpty(tenantSlug, u.secCfg.DefaultTenantSlug))
	if err != nil || tenant == nil || tenant.Status != "active" {
		return nil, errs.ErrNotFound
	}
	idpCfg, err := u.tenantRepo.GetIDPConfig(ctx, tenant.ID, providerAlias)
	if err != nil || idpCfg == nil {
		return nil, fmt.Errorf("%w: SSO provider %q not configured", errs.ErrNotFound, providerAlias)
	}

	verifier := randomBase64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomBase64URL(24)
	nonce := randomBase64URL(16)
	proto := strings.ToLower(strings.TrimSpace(idpCfg.Protocol))
	if proto == "" {
		proto = "oidc"
	}

	pending := oidcStatePayload{
		TenantID: tenant.ID, Provider: providerAlias, CodeVerifier: verifier,
		RedirectURI: redirectURI, Nonce: nonce,
	}
	if proto == "saml" {
		pending.RedirectURI = nonEmpty(samlACS, redirectURI)
		authURL, id, err := security.BuildSAMLAuthnRequestURL(
			idpCfg.ClientID, pending.RedirectURI, idpCfg.SAMLMetadataXML, state,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid SAML configuration", errs.ErrValidation)
		}
		pending.SAMLRequestID = id
		if err := u.saveSSOState(ctx, state, pending); err != nil {
			return nil, err
		}
		return &domain.OIDCAuthorizationURL{URL: authURL, State: state, Protocol: "saml"}, nil
	}

	authURL, err := u.oidcClient.BuildAuthorizationURL(ctx, idpCfg, redirectURI, state, challenge, nonce)
	if err != nil {
		return nil, err
	}
	if err := u.saveSSOState(ctx, state, pending); err != nil {
		return nil, err
	}
	return &domain.OIDCAuthorizationURL{
		URL:           authURL,
		State:         state,
		Protocol:      "oidc",
		CodeChallenge: challenge,
	}, nil
}

func (u *SSOUsecase) saveSSOState(ctx context.Context, state string, pending oidcStatePayload) error {
	raw, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	if err := u.sessionStore.SaveOIDCState(ctx, state, string(raw), 5*time.Minute); err != nil {
		return errs.ErrServiceUnavailable
	}
	return nil
}

func (u *SSOUsecase) SAMLMetadata(ctx context.Context, tenantSlug, providerAlias, acsURL string) (string, error) {
	tenant, err := u.tenantRepo.GetTenantBySlug(ctx, nonEmpty(tenantSlug, u.secCfg.DefaultTenantSlug))
	if err != nil || tenant == nil || tenant.Status != "active" {
		return "", errs.ErrNotFound
	}
	idpCfg, err := u.tenantRepo.GetIDPConfig(ctx, tenant.ID, providerAlias)
	if err != nil || idpCfg == nil || !strings.EqualFold(idpCfg.Protocol, "saml") {
		return "", errs.ErrNotFound
	}
	metadata, err := security.BuildSAMLSPMetadata(idpCfg.ClientID, acsURL, idpCfg.SAMLMetadataXML)
	if err != nil {
		return "", fmt.Errorf("%w: invalid SAML configuration or ACS URL", errs.ErrValidation)
	}
	return metadata, nil
}

func (u *SSOUsecase) CallbackSAML(ctx context.Context, tenantSlug, providerAlias, samlResponse, relayState, deviceID, ip string) (*domain.TokenResponse, error) {
	if u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(samlResponse) == "" || strings.TrimSpace(relayState) == "" {
		return nil, fmt.Errorf("%w: samlResponse and relayState are required", errs.ErrValidation)
	}
	rawState, err := u.sessionStore.ConsumeOIDCState(ctx, relayState)
	if err != nil {
		return nil, errs.ErrServiceUnavailable
	}
	if rawState == "" {
		return nil, errs.ErrUnauthorized
	}
	var st oidcStatePayload
	if err := json.Unmarshal([]byte(rawState), &st); err != nil || st.Provider != providerAlias {
		return nil, errs.ErrUnauthorized
	}
	idpCfg, err := u.tenantRepo.GetIDPConfig(ctx, st.TenantID, providerAlias)
	if err != nil || idpCfg == nil || !strings.EqualFold(idpCfg.Protocol, "saml") {
		return nil, errs.ErrUnauthorized
	}
	assertion, err := security.VerifySAMLResponse(samlResponse, idpCfg.SAMLMetadataXML, idpCfg.ClientID, st.RedirectURI, st.SAMLRequestID)
	if err != nil {
		return nil, fmt.Errorf("%w: SAML assertion could not be verified", errs.ErrUnauthorized)
	}
	return u.issueWorkforceSession(ctx, st.TenantID, providerAlias, &domain.OIDCUserInfo{
		Subject:       assertion.NameID,
		Email:         assertion.Email,
		Name:          assertion.Name,
		EmailVerified: true,
	}, deviceID, ip)
}

func (u *SSOUsecase) Callback(ctx context.Context, tenantSlug, providerAlias, state, code, redirectURI, deviceID, ip string) (*domain.TokenResponse, error) {
	if u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(state) == "" || strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("%w: state and code are required", errs.ErrValidation)
	}

	rawState, err := u.sessionStore.ConsumeOIDCState(ctx, state)
	if err != nil {
		return nil, errs.ErrServiceUnavailable
	}
	if rawState == "" {
		return nil, errs.ErrUnauthorized
	}

	var st oidcStatePayload
	if err := json.Unmarshal([]byte(rawState), &st); err != nil || st.Provider != providerAlias {
		return nil, errs.ErrUnauthorized
	}

	idpCfg, err := u.tenantRepo.GetIDPConfig(ctx, st.TenantID, providerAlias)
	if err != nil || idpCfg == nil || st.SAMLRequestID != "" || strings.EqualFold(idpCfg.Protocol, "saml") {
		return nil, errs.ErrUnauthorized
	}

	if redirectURI != "" && redirectURI != st.RedirectURI {
		return nil, errs.ErrUnauthorized
	}
	info, err := u.oidcClient.ExchangeAndVerify(ctx, idpCfg, code, st.CodeVerifier, st.RedirectURI, st.Nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errs.ErrUnauthorized, err)
	}

	if info == nil || !info.EmailVerified {
		return nil, errs.ErrUnauthorized
	}
	_ = tenantSlug
	return u.issueWorkforceSession(ctx, st.TenantID, providerAlias, info, deviceID, ip)
}

func (u *SSOUsecase) issueWorkforceSession(
	ctx context.Context,
	tenantID, providerAlias string,
	info *domain.OIDCUserInfo,
	deviceID, ip string,
) (*domain.TokenResponse, error) {
	emailBlind := security.BlindIndex(u.blindIndexKey, info.Email)
	user, err := u.userRepo.GetByEmailBlindIdx(ctx, emailBlind)
	if err != nil {
		return nil, err
	}

	if user != nil && (!strings.EqualFold(user.UserType, "workforce") || !strings.EqualFold(user.Status, "active")) {
		return nil, errs.ErrForbidden
	}

	now := time.Now().UTC()
	if user == nil {
		dek, dekRef, err := u.kms.GenerateWrappedDEK(ctx)
		if err != nil {
			return nil, err
		}
		emailEnc, err := security.EncryptPII(dek, strings.ToLower(info.Email))
		if err != nil {
			return nil, err
		}
		uid := newUUIDv7String()
		user = &domain.IAMUser{
			ID:              uid,
			DefaultTenantID: tenantID,
			TenantID:        tenantID,
			Name:            info.Name,
			Username:        buildUsername(info.Name, uid),
			Email:           strings.ToLower(info.Email),
			EmailBlindIdx:   emailBlind,
			EmailEnc:        emailEnc,
			PasswordHash:    "", // Workforce accounts never store corporate password in FolksArt (ADR-001)
			UserType:        "workforce",
			Status:          "Active",
			KYCStatus:       "Verified",
			Department:      "Workforce",
			UserDEKKMSRef:   dekRef,
			IsVerified:      true,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := u.uow.Execute(ctx, func(txCtx context.Context) error {
			if err := u.userRepo.Store(txCtx, user); err != nil {
				return err
			}
			mid := newUUIDv7String()
			return u.tenantRepo.CreateMembership(txCtx, &domain.TenantMembership{
				ID:         mid,
				TenantID:   tenantID,
				UserID:     uid,
				Status:     "active",
				Department: "Workforce",
			})
		}); err != nil {
			return nil, err
		}
	}

	if u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	scopes, authVer, err := resolveScopesAuthoritative(ctx, u.authZ, tenantID, user.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: authorization verification failed", errs.ErrServiceUnavailable)
	}
	if authVer <= 0 {
		return nil, errs.ErrForbidden
	}

	rawAccess, accessHash, err := u.opaqueMgr.GenerateAccessToken()
	if err != nil {
		return nil, err
	}
	rawRefresh, refreshHash, err := u.opaqueMgr.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	accessTTL := nonZeroDuration(u.secCfg.AccessTokenTTL, 15*time.Minute)
	refreshIdleTTL := nonZeroDuration(u.secCfg.RefreshIdleTTL, 7*24*time.Hour)
	refreshAbsTTL := nonZeroDuration(u.secCfg.RefreshAbsoluteTTL, 30*24*time.Hour)

	sess := &domain.Session{
		ID:               newUUIDv7String(),
		CreatedAt:        now,
		TenantID:         tenantID,
		UserID:           user.ID,
		ActorType:        "workforce",
		FamilyID:         newUUIDv7String(),
		DeviceID:         nonEmpty(deviceID, "sso-browser"),
		Device:           "Workforce SSO (" + providerAlias + ")",
		DeviceType:       "web",
		IPAddress:        nonEmpty(ip, "127.0.0.1"),
		AccessTokenHash:  accessHash,
		RefreshTokenHash: refreshHash,
		IdleExpiresAt:    now.Add(refreshIdleTTL),
		LastActiveAt:     now,
		ExpiresAt:        now.Add(refreshAbsTTL),
	}

	if err := u.uow.Execute(ctx, func(txCtx context.Context) error {
		return u.sessionRepo.CreateWithTokenIndex(txCtx, sess, accessHash, refreshHash, now.Add(accessTTL), now.Add(refreshIdleTTL))
	}); err != nil {
		return nil, err
	}

	rec := buildSessionCacheRecord(sess, user, scopes, authVer, now.Add(accessTTL))
	if err := u.sessionStore.SaveAccessSession(ctx, accessHash, rec, accessTTL); err != nil {
		_ = u.sessionRepo.RevokePartitioned(ctx, sess.ID, sess.CreatedAt)
		return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
	}
	if err := u.sessionStore.SaveRefreshSession(ctx, refreshHash, rec, refreshIdleTTL); err != nil {
		_ = u.sessionRepo.RevokePartitioned(ctx, sess.ID, sess.CreatedAt)
		return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
	}

	return &domain.TokenResponse{
		AccessToken:  rawAccess,
		RefreshToken: rawRefresh,
		TokenType:    "Bearer",
		ExpiresIn:    int(accessTTL.Seconds()),
		SessionID:    sess.ID,
		User:         user,
	}, nil
}

func randomBase64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
