package usecases

import (
	"context"
	"sort"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func percentileDuration(samples []time.Duration, pct float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * pct)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// TestIntrospectAndAuthZLocalLatency measures warm local in-process + miniredis
// latencies for Introspect (with EdDSA Phantom JWT) and cached AuthZ checks.
// Note: This validates code-path overhead locally; distributed staging SLOs require multi-AZ load tests.
func TestIntrospectAndAuthZLocalLatency(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	phantomMgr, err := security.NewPhantomJWTManager("kid-slo", "")
	if err != nil {
		t.Fatal(err)
	}

	tid := "0193a800-0000-7000-8000-000000000001"
	uid := "0193a800-0000-7000-8000-000000000777"
	authZRepo := &memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			tid + ":" + uid: {
				MembershipID: "m-slo", TenantID: tid, UserID: uid,
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames: []string{"customer_default"}, Permissions: []string{"ciam:profile:read"},
			},
		},
	}
	authZUC := NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	introUC := NewIntrospectUsecase(sessStore, newMemSessionV1Repo(), &memUserV1Repo{}, nil, opaqueMgr, phantomMgr, authZUC, func() bool { return false })

	rawTok, tokHash, err := opaqueMgr.GenerateAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ctx := context.Background()
	if err := sessStore.SaveAccessSession(ctx, tokHash, domain.SessionCacheRecord{
		SessionID:        "sess-slo",
		SessionCreatedAt: now,
		UserID:           uid,
		TenantID:         tid,
		ActorType:        "customer",
		DeviceID:         "dev-slo",
		AuthVersion:      1,
		Scopes:           []string{"ciam:profile:read"},
		ExpiresAt:        now.Add(15 * time.Minute),
	}, 15*time.Minute); err != nil {
		t.Fatal(err)
	}

	// Warm caches before sampling.
	if ok, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tid, UserID: uid, Action: "ciam:profile:read", OwnerID: uid}); err != nil || !ok {
		t.Fatalf("warm authz failed: ok=%v err=%v", ok, err)
	}
	if resp, err := introUC.Introspect(ctx, rawTok); err != nil || !resp.Active || resp.PhantomJWT == "" {
		t.Fatalf("warm introspect failed: resp=%+v err=%v", resp, err)
	}

	const iterations = 200
	authZSamples := make([]time.Duration, 0, iterations)
	introSamples := make([]time.Duration, 0, iterations)

	for i := 0; i < iterations; i++ {
		t0 := time.Now()
		ok, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tid, UserID: uid, Action: "ciam:profile:read", OwnerID: uid})
		authZSamples = append(authZSamples, time.Since(t0))
		if err != nil || !ok {
			t.Fatalf("authz iter %d failed: ok=%v err=%v", i, ok, err)
		}

		t1 := time.Now()
		resp, err := introUC.Introspect(ctx, rawTok)
		introSamples = append(introSamples, time.Since(t1))
		if err != nil || !resp.Active {
			t.Fatalf("introspect iter %d failed: resp=%+v err=%v", i, resp, err)
		}
	}

	aP50, aP95, aP99 := percentileDuration(authZSamples, 0.50), percentileDuration(authZSamples, 0.95), percentileDuration(authZSamples, 0.99)
	iP50, iP95, iP99 := percentileDuration(introSamples, 0.50), percentileDuration(introSamples, 0.95), percentileDuration(introSamples, 0.99)
	t.Logf("LOCAL_AUTHZ_LATENCY n=%d p50=%s p95=%s p99=%s", iterations, aP50, aP95, aP99)
	t.Logf("LOCAL_INTROSPECT_LATENCY n=%d p50=%s p95=%s p99=%s", iterations, iP50, iP95, iP99)

	if aP95 >= 25*time.Millisecond || aP99 >= 60*time.Millisecond {
		t.Fatalf("local authz latency exceeded threshold: p95=%s p99=%s", aP95, aP99)
	}
	if iP95 >= 25*time.Millisecond || iP99 >= 60*time.Millisecond {
		t.Fatalf("local introspect latency exceeded threshold: p95=%s p99=%s", iP95, iP99)
	}
}

func BenchmarkIntrospectWithPhantomJWT(b *testing.B) {
	mrSess := miniredis.RunT(b)
	mrAuthZ := miniredis.RunT(b)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	b.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	phantomMgr, _ := security.NewPhantomJWTManager("kid-bench", "")

	tid := "0193a800-0000-7000-8000-000000000001"
	uid := "0193a800-0000-7000-8000-000000000888"
	authZRepo := &memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			tid + ":" + uid: {
				MembershipID: "m-bench", TenantID: tid, UserID: uid,
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames: []string{"customer_default"}, Permissions: []string{"ciam:profile:read"},
			},
		},
	}
	authZUC := NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	introUC := NewIntrospectUsecase(sessStore, newMemSessionV1Repo(), &memUserV1Repo{}, nil, opaqueMgr, phantomMgr, authZUC, func() bool { return false })

	rawTok, tokHash, _ := opaqueMgr.GenerateAccessToken()
	ctx := context.Background()
	now := time.Now().UTC()
	_ = sessStore.SaveAccessSession(ctx, tokHash, domain.SessionCacheRecord{
		SessionID: "sess-b", SessionCreatedAt: now, UserID: uid, TenantID: tid, ActorType: "customer", ExpiresAt: now.Add(time.Hour),
	}, time.Hour)
	_, _ = introUC.Introspect(ctx, rawTok)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := introUC.Introspect(ctx, rawTok); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthZCheckPermissionCacheHit(b *testing.B) {
	mrSess := miniredis.RunT(b)
	mrAuthZ := miniredis.RunT(b)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	b.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	tid := "0193a800-0000-7000-8000-000000000001"
	uid := "0193a800-0000-7000-8000-000000000999"
	authZUC := NewAuthZUsecase(&memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			tid + ":" + uid: {
				MembershipID: "m-b2", TenantID: tid, UserID: uid,
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames: []string{"customer_default"}, Permissions: []string{"ciam:profile:read"},
			},
		},
	}, sessStore, authzCache, nil)

	ctx := context.Background()
	_, _ = authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tid, UserID: uid, Action: "ciam:profile:read", OwnerID: uid})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tid, UserID: uid, Action: "ciam:profile:read", OwnerID: uid}); err != nil {
			b.Fatal(err)
		}
	}
}
