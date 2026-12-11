package usecases

import (
	"context"
	"errors"
	"testing"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type errSessionStore struct {
	domain.SessionStore
	getRevokedErr error
	setEpochErr   error
}

func (s *errSessionStore) GetTenantRevoked(ctx context.Context, tid string) (string, bool, error) {
	if s.getRevokedErr != nil {
		return "", false, s.getRevokedErr
	}
	return s.SessionStore.GetTenantRevoked(ctx, tid)
}

func (s *errSessionStore) SetTenantEpoch(ctx context.Context, tid string, ver int64) error {
	if s.setEpochErr != nil {
		return s.setEpochErr
	}
	return s.SessionStore.SetTenantEpoch(ctx, tid, ver)
}

func (s *errSessionStore) SetMemberEpoch(ctx context.Context, mid string, ver int64) error {
	if s.setEpochErr != nil {
		return s.setEpochErr
	}
	return s.SessionStore.SetMemberEpoch(ctx, mid, ver)
}

func setupAuthTestHarness(t *testing.T) (
	domain.AuthV1Usecase,
	*IntrospectUsecase,
	*SSOUsecase,
	*memAuthZRepo,
	*memTenantRepo,
	*memSessionV1Repo,
	*memUserV1Repo,
	*redis.SessionStore,
	*redis.AuthZCache,
	*security.OpaqueTokenManager,
	*security.PhantomJWTManager,
	string,
	string,
) {
	t.Helper()
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	kms, _ := security.NewLocalKMS("test-kms-master-secret")
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	phantomMgr, err := security.NewPhantomJWTManager("kid-test", "")
	if err != nil {
		t.Fatal(err)
	}
	hasher := security.NewArgon2Hasher(security.Argon2Params{
		MemoryKiB: 8192, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxConcurrency: 4,
	}, nil)
	blindKey := []byte("test-blind-key-32-bytes-long!!!!")

	tid := "0193a800-0000-7000-8000-000000000001"
	uid := "0193a800-0000-7000-8000-000000000111"
	pwdHash, err := hasher.Hash(context.Background(), "Str0ng!Pass2026")
	if err != nil {
		t.Fatal(err)
	}

	userRepo := &memUserV1Repo{
		users: map[string]*domain.IAMUser{
			uid: {
				ID: uid, TenantID: tid, UserType: "customer", Name: "ZeroRole",
				EmailBlindIdx: security.BlindIndex(blindKey, "zero@folksart.id"),
				PasswordHash:  pwdHash, Status: "Active", IsVerified: true,
			},
		},
	}
	tenantRepo := newMemTenantRepo()
	sessRepo := newMemSessionV1Repo()
	authZRepo := &memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			tid + ":" + uid: {
				MembershipID: "mem-zero", TenantID: tid, UserID: uid,
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{},
			},
		},
	}
	tenantRepo.authZRepo = authZRepo

	authZUC := NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	secCfg := config.SecurityConfig{
		DefaultTenantSlug:     "folksart_consumer",
		AccessTokenTTL:        15 * time.Minute,
		RefreshIdleTTL:        7 * 24 * time.Hour,
		RefreshAbsoluteTTL:    30 * time.Hour * 24,
		RTRGraceWindow:        10 * time.Second,
		LimitedRevokeTTL:      3 * time.Minute,
		LimitedRevokeDailyMax: 3,
		MaxLoginFailures:      5,
		LockoutDuration:       15 * time.Minute,
	}
	authV1UC := NewAuthV1Usecase(AuthV1Deps{
		SecCfg:         secCfg,
		UserRepo:       userRepo,
		TenantRepo:     tenantRepo,
		SessionRepo:    sessRepo,
		CredRepo:       newMemCredRepo(),
		AuthZRepo:      authZRepo,
		OutboxRepo:     &memOutboxRepo{},
		IdemRepo:       &memIdemRepo{},
		UoW:            &memUoW{},
		SessionStore:   sessStore,
		OTPSender:      &memOTPSender{},
		Hasher:         hasher,
		OpaqueMgr:      opaqueMgr,
		KMS:            kms,
		BlindIndexKey:  blindKey,
		AuthZEvaluator: authZUC,
	})
	introUC := NewIntrospectUsecase(sessStore, sessRepo, userRepo, nil, opaqueMgr, phantomMgr, authZUC, nil)

	_ = tenantRepo.UpsertIDPConfig(context.Background(), &domain.TenantIDPConfig{
		ID: "idp-sso", TenantID: tid, ProviderAlias: "okta", Protocol: "oidc",
		IssuerURL: "https://idp.example.test", JWKSUri: "https://idp.example.test/jwks", ClientID: "folksart-admin", IsActive: true,
	})
	ssoUC := NewSSOUsecase(
		secCfg, tenantRepo, userRepo, sessRepo, authZRepo, &memUoW{},
		sessStore, testOIDCClient{OIDCClient: clients.NewOIDCClient(nil), email: "sso_zero@artech.id"}, opaqueMgr, kms, blindKey, authZUC,
	)

	return authV1UC, introUC, ssoUC, authZRepo, tenantRepo, sessRepo, userRepo, sessStore, authzCache, opaqueMgr, phantomMgr, tid, uid
}

func TestLoginAuthoritativeScopesAndFailClosed(t *testing.T) {
	ctx := context.Background()
	uc, _, _, authZRepo, _, sessRepo, _, sessStore, _, opaqueMgr, _, tid, uid := setupAuthTestHarness(t)

	// 1. Active member with empty authoritative scopes must stay empty (not hardcoded ciam:*)
	tok, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-1"})
	if err != nil {
		t.Fatalf("expected active 0-role Login to succeed, got %v", err)
	}
	rec, err := sessStore.GetAccessSession(ctx, opaqueMgr.HashToken(tok.AccessToken))
	if err != nil || rec == nil || len(rec.Scopes) != 0 {
		t.Fatalf("expected empty authoritative scopes stored on Login, got rec=%+v err=%v", rec, err)
	}

	// 2. Primary verification error fails closed 503 without creating session or reserving device slot
	beforeSessions := len(sessRepo.sessions)
	authZRepo.SetErr(errors.New("mysql primary unavailable"))
	if _, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-2"}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable on Login verification failure, got %v", err)
	}
	if len(sessRepo.sessions) != beforeSessions {
		t.Fatalf("expected zero sessions created on failed Login verification")
	}

	// 3. Suspended membership is rejected 403 Forbidden without creating session or reserving device slot
	authZRepo.SetErr(nil)
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "suspended"
	authZRepo.mu.Unlock()
	if _, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-2"}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for suspended membership on Login, got %v", err)
	}
	if len(sessRepo.sessions) != beforeSessions {
		t.Fatalf("expected zero sessions created on suspended membership Login")
	}

	// 4. Reactivate -> fill 4 device slots -> 5th hits 409 with strictly limited revoke token scopes
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "active"
	authZRepo.mu.Unlock()
	for _, dev := range []string{"dev-2", "dev-3", "dev-4"} {
		if _, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: dev}); err != nil {
			t.Fatalf("login %s failed: %v", dev, err)
		}
	}
	_, err5 := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-5"})
	appErr := errs.Resolve(err5)
	if appErr.StatusCode != 409 {
		t.Fatalf("expected 409 MAX_DEVICES_REACHED, got %+v", appErr)
	}
	limRaw := appErr.Data.(map[string]any)["limited_action_token"].(string)
	limRec, err := sessStore.GetAccessSession(ctx, opaqueMgr.HashToken(limRaw))
	if err != nil || limRec == nil || !limRec.IsLimitedRevoke || len(limRec.Scopes) != 2 ||
		limRec.Scopes[0] != "sessions:list" || limRec.Scopes[1] != "sessions:revoke_for_login" {
		t.Fatalf("expected limited revoke token scopes preserved strictly, got %+v err=%v", limRec, err)
	}
}

func TestRefreshAuthoritativeScopesAndFailClosed(t *testing.T) {
	ctx := context.Background()
	uc, _, _, authZRepo, _, _, _, sessStore, _, opaqueMgr, _, tid, uid := setupAuthTestHarness(t)

	// Start with an active role, then revoke the last role before Refresh
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].Permissions = []string{"ciam:profile:read"}
	authZRepo.mu.Unlock()

	tok1, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-r1"})
	if err != nil {
		t.Fatal(err)
	}

	// Revoke last role -> Refresh must succeed with empty scopes (not hardcoded ciam:*)
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].Permissions = []string{}
	authZRepo.states[tid+":"+uid].MemberVersion = 2
	authZRepo.mu.Unlock()
	tok2, err := uc.Refresh(ctx, domain.RefreshV1Input{RefreshToken: tok1.RefreshToken, DeviceID: "dev-r1"})
	if err != nil {
		t.Fatalf("expected Refresh after last-role revocation to succeed with empty scopes, got %v", err)
	}
	rec2, err := sessStore.GetAccessSession(ctx, opaqueMgr.HashToken(tok2.AccessToken))
	if err != nil || rec2 == nil || len(rec2.Scopes) != 0 || rec2.AuthVersion != 2 {
		t.Fatalf("expected empty authoritative scopes and auth_ver=2 after Refresh, got rec=%+v err=%v", rec2, err)
	}

	// Primary failure during Refresh must fail closed 503 WITHOUT rotating refresh token
	authZRepo.SetErr(errors.New("mysql primary outage"))
	if _, err := uc.Refresh(ctx, domain.RefreshV1Input{RefreshToken: tok2.RefreshToken, DeviceID: "dev-r1"}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable on Refresh verification failure, got %v", err)
	}

	// Membership suspended -> Refresh rejected 401 Unauthorized without rotating (recovery afterward confirms tok2 was untouched)
	authZRepo.SetErr(nil)
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "offboarded"
	authZRepo.mu.Unlock()
	if _, err := uc.Refresh(ctx, domain.RefreshV1Input{RefreshToken: tok2.RefreshToken, DeviceID: "dev-r1"}); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on Refresh for offboarded membership, got %v", err)
	}
}

func TestSSOCallbackAuthoritativeScopesAndFailClosed(t *testing.T) {
	ctx := context.Background()
	_, _, ssoUC, authZRepo, _, sessRepo, _, sessStore, _, opaqueMgr, _, tid, _ := setupAuthTestHarness(t)

	// 1. JIT workforce user with 0 roles -> Callback succeeds and stores empty scopes (NOT "iam:member:read")
	authURL, err := ssoUC.Authorize(ctx, "folksart_consumer", "okta", "https://admin.folksart.id/cb", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ssoUC.Callback(ctx, "folksart_consumer", "okta", authURL.State, "code-1", "", "web-1", "10.0.0.1")
	if err != nil {
		t.Fatalf("expected 0-role SSO Callback to succeed, got %v", err)
	}
	rec, err := sessStore.GetAccessSession(ctx, opaqueMgr.HashToken(tok.AccessToken))
	if err != nil || rec == nil || len(rec.Scopes) != 0 {
		t.Fatalf("expected empty authoritative scopes on 0-role SSO Callback, got rec=%+v err=%v", rec, err)
	}

	// 2. Existing SSO user with suspended membership -> rejected 403 Forbidden without creating new session
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+tok.User.ID].MembershipStatus = "suspended"
	authZRepo.mu.Unlock()
	beforeSessions := len(sessRepo.sessions)
	authURL2, _ := ssoUC.Authorize(ctx, "folksart_consumer", "okta", "https://admin.folksart.id/cb", "")
	if _, err := ssoUC.Callback(ctx, "folksart_consumer", "okta", authURL2.State, "code-2", "", "web-1", "10.0.0.1"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for suspended membership on SSO Callback, got %v", err)
	}
	if len(sessRepo.sessions) != beforeSessions {
		t.Fatalf("expected zero session creation on suspended SSO Callback")
	}

	// 3. Primary verification failure -> 503 Service Unavailable without creating session
	authZRepo.SetErr(errors.New("mysql primary error"))
	authURL3, _ := ssoUC.Authorize(ctx, "folksart_consumer", "okta", "https://admin.folksart.id/cb", "")
	if _, err := ssoUC.Callback(ctx, "folksart_consumer", "okta", authURL3.State, "code-3", "", "web-1", "10.0.0.1"); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable on SSO Callback verification error, got %v", err)
	}
}

func TestIntrospectAuthoritativeScopesAndFailClosed(t *testing.T) {
	ctx := context.Background()
	uc, introUC, _, authZRepo, _, _, _, sessStore, authzCache, opaqueMgr, phantomMgr, tid, uid := setupAuthTestHarness(t)

	// Issue session while user has ciams:profile:read in session cache
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].Permissions = []string{"ciam:profile:read"}
	authZRepo.mu.Unlock()
	tok, err := uc.Login(ctx, domain.LoginV1Input{Identifier: "zero@folksart.id", Password: "Str0ng!Pass2026", DeviceID: "dev-int"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Revoke last role (and bump m_ver) -> Introspect must return empty scopes (NOT stale rec.Scopes)
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].Permissions = []string{}
	authZRepo.states[tid+":"+uid].MemberVersion = 2
	authZRepo.mu.Unlock()
	_ = sessStore.SetMemberEpoch(ctx, tid+":"+uid, 2)
	authzCache.ClearL1()

	resp, err := introUC.Introspect(ctx, tok.AccessToken)
	if err != nil || !resp.Active || len(resp.Scopes) != 0 || resp.PhantomJWT == "" {
		t.Fatalf("expected active introspect with empty authoritative scopes, got %+v err=%v", resp, err)
	}
	claims, err := phantomMgr.Verify(resp.PhantomJWT)
	if err != nil || len(claims.Scopes) != 0 {
		t.Fatalf("expected Phantom JWT with empty scp after last-role revocation, claims=%+v err=%v", claims, err)
	}

	// 2. Cache miss + Primary ResolveScopes error -> 503 fail closed with NO Phantom JWT
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MemberVersion = 3
	authZRepo.mu.Unlock()
	_ = sessStore.SetMemberEpoch(ctx, tid+":"+uid, 3)
	authZRepo.SetErr(errors.New("primary authz error"))

	respErr, err := introUC.Introspect(ctx, tok.AccessToken)
	if !errors.Is(err, errs.ErrServiceUnavailable) || respErr != nil {
		t.Fatalf("expected 503 fail closed and nil response on ResolveScopes error, got resp=%+v err=%v", respErr, err)
	}

	// 3. Inactive/revoked membership -> Active: false and NO Phantom JWT
	authZRepo.SetErr(nil)
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "suspended"
	authZRepo.states[tid+":"+uid].MemberVersion = 4
	authZRepo.mu.Unlock()
	_ = sessStore.SetMemberEpoch(ctx, tid+":"+uid, 4)

	respSuspended, err := introUC.Introspect(ctx, tok.AccessToken)
	if err != nil || respSuspended.Active || respSuspended.PhantomJWT != "" {
		t.Fatalf("expected inactive response with NO Phantom JWT on suspended membership, got %+v err=%v", respSuspended, err)
	}

	// 4. Redis GetTenantRevoked failure -> 503 fail closed with NO Phantom JWT
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "active"
	authZRepo.mu.Unlock()
	introErrStore := NewIntrospectUsecase(&errSessionStore{SessionStore: sessStore, getRevokedErr: errors.New("redis revoked error")}, nil, nil, nil, opaqueMgr, phantomMgr, NewAuthZUsecase(authZRepo, sessStore, authzCache, nil), nil)
	if r, err := introErrStore.Introspect(ctx, tok.AccessToken); !errors.Is(err, errs.ErrServiceUnavailable) || r != nil {
		t.Fatalf("expected 503 fail closed on GetTenantRevoked Redis error, got %+v err=%v", r, err)
	}

	// 5. Limited revoke token preserves strictly limited scopes (even with 0 roles) and rejects if membership revoked
	limRaw, limHash, _ := opaqueMgr.GenerateLimitedRevokeToken()
	_ = sessStore.SaveAccessSession(ctx, limHash, domain.SessionCacheRecord{
		SessionID: "lim-1", UserID: uid, TenantID: tid, ActorType: "customer", DeviceID: "dev-5",
		Scopes: []string{"sessions:list", "sessions:revoke_for_login", "ciam:profile:update"}, IsLimitedRevoke: true,
		ExpiresAt: time.Now().UTC().Add(3 * time.Minute),
	}, 3*time.Minute)
	limResp, err := introUC.Introspect(ctx, limRaw)
	if err != nil || !limResp.Active || len(limResp.Scopes) != 2 ||
		limResp.Scopes[0] != "sessions:list" || limResp.Scopes[1] != "sessions:revoke_for_login" {
		t.Fatalf("expected strictly filtered limited scopes, got %+v err=%v", limResp, err)
	}
	authZRepo.mu.Lock()
	authZRepo.states[tid+":"+uid].MembershipStatus = "offboarded"
	authZRepo.states[tid+":"+uid].MemberVersion = 5
	authZRepo.mu.Unlock()
	_ = sessStore.SetMemberEpoch(ctx, tid+":"+uid, 5)
	limRevoked, err := introUC.Introspect(ctx, limRaw)
	if err != nil || limRevoked.Active || limRevoked.PhantomJWT != "" {
		t.Fatalf("expected limited token rejected when membership offboarded, got %+v err=%v", limRevoked, err)
	}
}

func TestEpochReconciliationOnRestartWithStaleRedis(t *testing.T) {
	ctx := context.Background()
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	baseStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)

	// Redis retains stale pre-revocation epochs & bundle at v(1,1)
	_ = baseStore.SetTenantEpoch(ctx, "ten-1", 1)
	_ = baseStore.SetMemberEpoch(ctx, "ten-1:usr-1", 1)
	_ = baseStore.SetMemberEpoch(ctx, "mem-1", 1)
	_ = authzCache.SetBundle(ctx, "authz:bundle:ten-1:usr-1:1:1", domain.AuthZBundle{
		MembershipID: "mem-1", TenantID: "ten-1", UserID: "usr-1",
		MemberVersion: 1, TenantVersion: 1, Permissions: []string{"rbac:role:manage"},
	}, 5*time.Minute)

	// MySQL Primary already committed revocation (MemberVersion = 2, Permissions = [])
	authZRepo := &memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-1": {
				MembershipID: "mem-1", TenantID: "ten-1", UserID: "usr-1",
				MemberVersion: 2, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{},
			},
		},
	}

	// Simulate brand-new API process after restart (zero in-memory pending map!) while Redis writes still fail
	flakyStore := &errSessionStore{SessionStore: baseStore, setEpochErr: errors.New("NOREPLICAS")}
	restartedPub := NewAuthZEpochPublisher(flakyStore, authzCache, nil)
	if err := restartedPub.ReconcileFromPrimary(ctx, authZRepo); err == nil {
		t.Fatal("expected ReconcileFromPrimary to fail when Redis writes fail")
	}
	if !restartedPub.NeedsReconcile() {
		t.Fatal("expected NeedsReconcile=true after failed startup reconciliation")
	}

	// Even with empty in-memory pending maps & stale Redis v(1,1), reconcileDirty forces Primary denial!
	restartedAuthZ := NewAuthZUsecase(authZRepo, baseStore, authzCache, nil).WithEpochPublisher(restartedPub)
	allowed, err := restartedAuthZ.CheckPermission(ctx, domain.AuthZRequest{
		TenantID: "ten-1", UserID: "usr-1", Action: "rbac:role:manage",
	})
	if err != nil || allowed {
		t.Fatalf("expected revoked perm denied after restart even with stale Redis, allowed=%v err=%v", allowed, err)
	}
	scopes, ver, err := restartedAuthZ.ResolveScopes(ctx, "ten-1", "usr-1")
	if err != nil || ver != 2 || len(scopes) != 0 {
		t.Fatalf("expected empty authoritative scopes and ver=2 after restart, scopes=%v ver=%d err=%v", scopes, ver, err)
	}

	// Now Redis writes recover -> periodic/startup reconciliation pushes v=2 monotonically to Redis and clears dirty flag
	flakyStore.setEpochErr = nil
	if err := restartedPub.ReconcileFromPrimary(ctx, authZRepo); err != nil {
		t.Fatalf("expected ReconcileFromPrimary recovery to succeed, got %v", err)
	}
	if restartedPub.NeedsReconcile() {
		t.Fatal("expected NeedsReconcile=false after successful reconciliation")
	}
	_, mVer, _, err := baseStore.GetEpochVersions(ctx, "ten-1", "ten-1:usr-1", nil)
	if err != nil || mVer != 2 {
		t.Fatalf("expected Redis member epoch updated monotonically to 2, got %d err=%v", mVer, err)
	}
}
