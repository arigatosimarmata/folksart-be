package usecases

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type flakyEpochSessionStore struct {
	domain.SessionStore
	mu         sync.Mutex
	failTenant int
	failMember int
	calls      int
}

func (s *flakyEpochSessionStore) SetTenantEpoch(ctx context.Context, tenantID string, version int64) error {
	s.mu.Lock()
	s.calls++
	if s.failTenant > 0 {
		s.failTenant--
		s.mu.Unlock()
		return errors.New("transient redis timeout")
	}
	s.mu.Unlock()
	return s.SessionStore.SetTenantEpoch(ctx, tenantID, version)
}

func (s *flakyEpochSessionStore) SetMemberEpoch(ctx context.Context, membershipID string, version int64) error {
	s.mu.Lock()
	s.calls++
	if s.failMember > 0 {
		s.failMember--
		s.mu.Unlock()
		return errors.New("transient redis timeout")
	}
	s.mu.Unlock()
	return s.SessionStore.SetMemberEpoch(ctx, membershipID, version)
}

func TestAuthZEpochPublisherRetryAndConvergence(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	baseStore := redis.NewSessionStore(sessCli)
	flakyStore := &flakyEpochSessionStore{SessionStore: baseStore, failTenant: 2}
	authzCache := redis.NewAuthZCache(authzCli)

	var fallbackCount atomic.Int32
	pub := NewAuthZEpochPublisher(flakyStore, authzCache, func(_, _ string) {
		fallbackCount.Add(1)
	}).WithRetryDelays([]time.Duration{time.Millisecond, time.Millisecond})

	ctx := context.Background()
	// Fails 2 times, succeeds on 3rd attempt
	pub.PublishTenantEpoch(ctx, "ten-1", "role-1", 4, 2)
	if pub.HasPendingSync("ten-1", "usr-1") {
		t.Fatal("expected zero pending sync after retry succeeded on 3rd attempt")
	}
	tVer, _, _, err := baseStore.GetEpochVersions(ctx, "ten-1", "", nil)
	if err != nil || tVer != 4 {
		t.Fatalf("expected converged Redis tenant epoch 4, got %d err=%v", tVer, err)
	}

	// Exhausts all retries -> marks pending -> CheckPermission bypasses stale cache & converges -> FlushPending succeeds
	flakyStore.mu.Lock()
	flakyStore.failTenant = 10
	flakyStore.mu.Unlock()
	pub.PublishTenantEpoch(ctx, "ten-1", "", 9, 0)
	if !pub.HasPendingSync("ten-1", "usr-1") || fallbackCount.Load() == 0 {
		t.Fatalf("expected pending sync and fallback recorded when retries exhausted")
	}

	// Simulate older value cached alongside pending sync: AuthZ must go to Primary
	authZRepo := &memAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-1": {
				MembershipID: "mem-1", TenantID: "ten-1", UserID: "usr-1",
				MemberVersion: 3, TenantVersion: 9, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{},
			},
		},
	}
	flakyStore.mu.Lock()
	flakyStore.failTenant = 0
	flakyStore.mu.Unlock()
	authZUC := NewAuthZUsecase(authZRepo, baseStore, authzCache, nil).WithEpochPublisher(pub)
	_ = authzCache.SetBundle(ctx, "authz:bundle:ten-1:usr-1:3:4", domain.AuthZBundle{
		MembershipID: "mem-1", TenantID: "ten-1", UserID: "usr-1",
		MemberVersion: 3, TenantVersion: 4, Permissions: []string{"rbac:role:manage"},
	}, 5*time.Minute)

	allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: "ten-1", UserID: "usr-1", Action: "rbac:role:manage"})
	if err != nil || allowed || authZRepo.primaryHits.Load() != 1 {
		t.Fatalf("expected Primary-on-Miss denial when pending sync existed, allowed=%v hits=%d err=%v", allowed, authZRepo.primaryHits.Load(), err)
	}
	if err := pub.FlushPending(ctx); err != nil {
		t.Fatalf("FlushPending error: %v", err)
	}
	if pub.HasPendingSync("ten-1", "usr-1") {
		t.Fatal("expected pending sync cleared after Primary load and FlushPending")
	}
}

func TestAuthoritativeChecksAndFailClosedOnPrimaryError(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)

	// Stale Redis cache has perm active at mVer=1, tVer=1, while Primary already revoked perm at mVer=2
	_ = sessStore.SetTenantEpoch(context.Background(), "ten-1", 1)
	_ = sessStore.SetMemberEpoch(context.Background(), "ten-1:usr-revoked", 1)
	_ = authzCache.SetBundle(context.Background(), "authz:bundle:ten-1:usr-revoked:1:1", domain.AuthZBundle{
		MembershipID: "mem-r", TenantID: "ten-1", UserID: "usr-revoked",
		MemberVersion: 1, TenantVersion: 1, Permissions: []string{"iam:service_client:manage", "authz:policy:manage"},
	}, 5*time.Minute)

	az := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-revoked": {
				MembershipID: "mem-r", TenantID: "ten-1", UserID: "usr-revoked",
				MemberVersion: 2, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{},
			},
		},
	}
	authZUC := NewAuthZUsecase(az, sessStore, authzCache, nil)
	ctx := context.Background()

	// Sensitive check bypasses stale cache completely and sees revocation
	allowed, tVer, mVer, err := authZUC.CheckPermissionAuthoritative(ctx, domain.AuthZRequest{
		TenantID: "ten-1", UserID: "usr-revoked", Action: "iam:service_client:manage",
	})
	if err != nil || allowed || tVer != 1 || mVer != 2 {
		t.Fatalf("expected authoritative denial with v(1,2), got allowed=%v v=(%d,%d) err=%v", allowed, tVer, mVer, err)
	}

	// Primary failure forces 503 ErrServiceUnavailable fail-closed on sensitive check & policy/service_client mutations
	az.err = errors.New("mysql primary connection lost")
	if _, _, _, err := authZUC.CheckPermissionAuthoritative(ctx, domain.AuthZRequest{
		TenantID: "ten-1", UserID: "usr-revoked", Action: "iam:service_client:manage",
	}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable when Primary unavailable, got %v", err)
	}

	polUC := NewPolicyUsecaseWithDeps(&mockPolicyRepo{policies: map[string]*domain.Policy{}}, &mockUserRepo{users: map[string]*domain.IAMUser{}}, az, nil, nil)
	actCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-revoked"})
	if _, err := polUC.CreatePolicy(actCtx, domain.Policy{Name: "p1", ResourcePattern: "r", ActionPattern: "a"}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected Policy CreatePolicy to fail closed 503 on Primary error, got %v", err)
	}
}
