package usecases

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type memARRepo struct {
	mu        sync.Mutex
	requests  map[string]*domain.AccessRequest
	approvals []*domain.AccessRequestApproval
}

func newMemARRepo() *memARRepo {
	return &memARRepo{requests: make(map[string]*domain.AccessRequest)}
}

func (m *memARRepo) GetByIDInTenant(_ context.Context, tenantID, id string) (*domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.requests[id]
	if !ok || r.TenantID != tenantID {
		return nil, nil
	}
	cp := *r
	cp.Approvals = append([]domain.AccessRequestApproval(nil), r.Approvals...)
	return &cp, nil
}

func (m *memARRepo) GetByIdempotencyKey(_ context.Context, tenantID, idemKey string) (*domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.requests {
		if r.TenantID == tenantID && r.IdempotencyKey == idemKey {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memARRepo) ListInTenant(_ context.Context, tenantID, status, requesterMemID string) ([]domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]domain.AccessRequest, 0)
	for _, r := range m.requests {
		if r.TenantID != tenantID {
			continue
		}
		if status != "" && r.Status != status {
			continue
		}
		if requesterMemID != "" && r.RequesterMembershipID != requesterMemID {
			continue
		}
		list = append(list, *r)
	}
	return list, nil
}

func (m *memARRepo) Store(_ context.Context, req *domain.AccessRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *req
	m.requests[req.ID] = &cp
	return nil
}

func (m *memARRepo) FinalizeStatusConditional(
	_ context.Context,
	tenantID, id, newStatus, currentStep string,
	expiresAt *time.Time,
	finalizedAt time.Time,
) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.requests[id]
	if !ok || r.TenantID != tenantID || r.Status != "pending" {
		return false, nil
	}
	r.Status = newStatus
	r.CurrentStep = currentStep
	r.ExpiresAt = expiresAt
	t := finalizedAt
	r.FinalizedAt = &t
	return true, nil
}

func (m *memARRepo) AddApproval(_ context.Context, approval *domain.AccessRequestApproval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.approvals = append(m.approvals, approval)
	return nil
}

type mockUnitOfWork struct{}

func (m *mockUnitOfWork) Execute(ctx context.Context, fn domain.TxFunc) error {
	return fn(ctx)
}

func setupARTestHarness(t *testing.T) (
	domain.AccessRequestUsecase,
	*memARRepo,
	*mockRoleRepo,
	*mockRoleAuthZRepo,
	*redis.SessionStore,
) {
	t.Helper()
	mr := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = cli.Close() })
	sessStore := redis.NewSessionStore(cli)
	epochPub := NewAuthZEpochPublisher(sessStore, nil, nil)

	arRepo := newMemARRepo()
	roleRepo := &mockRoleRepo{
		roles: map[string]*domain.Role{
			"role-std":  {ID: "role-std", TenantID: "ten-1", Name: "audit_reader", Permissions: []string{"audit:log:read"}},
			"role-priv": {ID: "role-priv", TenantID: "ten-1", Name: "sec_reviewer", IsPrivileged: true, Permissions: []string{"audit:log:read"}},
			"role-t2":   {ID: "role-t2", TenantID: "ten-2", Name: "other_role", Permissions: []string{"audit:log:read"}},
		},
		memberships: map[string]testMembership{
			"mem-req": {id: "mem-req", tenantID: "ten-1", userID: "usr-req"},
			"mem-mgr": {id: "mem-mgr", tenantID: "ten-1", userID: "usr-mgr"},
			"mem-sec": {id: "mem-sec", tenantID: "ten-1", userID: "usr-sec"},
			"mem-t2":  {id: "mem-t2", tenantID: "ten-2", userID: "usr-t2"},
		},
		userRoles: make(map[string]string),
	}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-req": {
				MembershipID: "mem-req", TenantID: "ten-1", UserID: "usr-req",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iga:request:create"},
			},
			"ten-1:usr-mgr": {
				MembershipID: "mem-mgr", TenantID: "ten-1", UserID: "usr-mgr",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iga:request:approve_l1"},
			},
			"ten-1:usr-sec": {
				MembershipID: "mem-sec", TenantID: "ten-1", UserID: "usr-sec",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iga:request:approve_l2"},
			},
			"ten-2:usr-t2": {
				MembershipID: "mem-t2", TenantID: "ten-2", UserID: "usr-t2",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iga:request:approve_l1", "iga:request:approve_l2"},
			},
		},
	}

	uc := NewAccessRequestUsecaseWithDeps(AccessRequestUsecaseDeps{
		ARRepo:         arRepo,
		RoleRepo:       roleRepo,
		AuthZRepo:      authZRepo,
		AuthZ:          NewAuthZUsecase(authZRepo, sessStore, nil, nil),
		IdemRepo:       &memIdemRepo{},
		UoW:            &mockUnitOfWork{},
		EpochPublisher: epochPub,
	})
	return uc, arRepo, roleRepo, authZRepo, sessStore
}

func TestAccessRequestUsecaseLifecycleAndGuards(t *testing.T) {
	uc, arRepo, roleRepo, authZRepo, sessStore := setupARTestHarness(t)
	reqCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-req"})
	mgrCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr"})
	otherCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-2", UserID: "usr-t2"})

	// 1. Foreign requester attribution & cross-tenant role rejected
	if _, err := uc.SubmitRequest(reqCtx, domain.AccessRequest{
		UserID: "usr-other", RoleID: "role-std", Reason: "spoof", DurationHours: 2,
	}, "sub-1"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 on foreign requester userId, got %v", err)
	}
	if _, err := uc.SubmitRequest(reqCtx, domain.AccessRequest{
		RoleID: "role-t2", Reason: "cross tenant", DurationHours: 2,
	}, "sub-2"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 on cross-tenant roleId, got %v", err)
	}

	// 2. Valid submit succeeds with tenant + membership binding
	req, err := uc.SubmitRequest(reqCtx, domain.AccessRequest{
		RoleID: "role-std", Reason: "Incident #123", DurationHours: 4,
	}, "sub-ok")
	if err != nil || req == nil || req.TenantID != "ten-1" || req.RequesterMembershipID != "mem-req" || req.CurrentStep != stepL1Manager {
		t.Fatalf("unexpected submit output: %+v err=%v", req, err)
	}

	// 3. List scoping: requester sees own tenant request; cross-tenant sees 0
	if list, err := uc.ListRequests(reqCtx, "pending"); err != nil || len(list) != 1 {
		t.Fatalf("expected 1 pending request for requester, got %d err=%v", len(list), err)
	}
	if listOther, err := uc.ListRequests(otherCtx, "pending"); err != nil || len(listOther) != 0 {
		t.Fatalf("expected 0 cross-tenant requests, got %d err=%v", len(listOther), err)
	}

	// 4. Mandatory Idempotency-Key & SOD-05 self-approval block & cross-tenant block
	if _, err := uc.ApproveRequest(mgrCtx, req.ID, "", "no idem"); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected 400 when Idempotency-Key missing, got %v", err)
	}
	authZRepo.states["ten-1:usr-req"].Permissions = append(authZRepo.states["ten-1:usr-req"].Permissions, "iga:request:approve_l1")
	if _, err := uc.ApproveRequest(reqCtx, req.ID, "self-app", "self"); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected 409 SOD_VIOLATION on self-approval, got %v", err)
	}
	if _, err := uc.ApproveRequest(otherCtx, req.ID, "xt-app", "cross"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 on cross-tenant approval, got %v", err)
	}

	// 5. Valid approval provisions role, bumps membership epoch in Redis, replays on idempotency, rejects second decision
	appr, err := uc.ApproveRequest(mgrCtx, req.ID, "mgr-app-1", "Approved for incident")
	if err != nil || appr.Status != statusApproved || appr.ExpiresAt == nil {
		t.Fatalf("expected approved request with expiresAt, got %+v err=%v", appr, err)
	}
	if roleRepo.userRoles["usr-req"] != "role-std" || roleRepo.assignedBy["usr-req"] != "usr-mgr" {
		t.Fatalf("expected JIT role provisioned with assignedBy=usr-mgr")
	}
	_, mVer, _, err := sessStore.GetEpochVersions(context.Background(), "ten-1", "ten-1:usr-req", nil)
	if err != nil || mVer != 1 {
		t.Fatalf("expected Redis member epoch 1 published monotonically, got %d err=%v", mVer, err)
	}
	replay, err := uc.ApproveRequest(mgrCtx, req.ID, "mgr-app-1", "Approved for incident")
	if err != nil || replay.Status != statusApproved {
		t.Fatalf("expected idempotent replay success, got %+v err=%v", replay, err)
	}
	if _, err := uc.ApproveRequest(mgrCtx, req.ID, "mgr-app-1", "different note"); !errors.Is(err, errs.ErrUnprocessableEntity) {
		t.Fatalf("expected 422 on idempotency payload mismatch, got %v", err)
	}
	if _, err := uc.RejectRequest(mgrCtx, req.ID, "mgr-rej-1", "too late"); !errors.Is(err, errs.ErrRequestAlreadyFinalized) {
		t.Fatalf("expected 409 REQUEST_ALREADY_FINALIZED after approval, got %v", err)
	}
	if len(arRepo.approvals) != 1 || arRepo.approvals[0].ApproverID != "usr-mgr" {
		t.Fatalf("expected single approval trail attributed to usr-mgr, got %+v", arRepo.approvals)
	}
}

func TestAccessRequestIdempotencyIsScopedToMembership(t *testing.T) {
	uc, arRepo, _, authZRepo, _ := setupARTestHarness(t)
	authZRepo.states["ten-1:usr-mgr"].Permissions = []string{"iga:request:create"}
	first := ctxutil.WithActor(t.Context(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-req"})
	second := ctxutil.WithActor(t.Context(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr"})
	legacy := domain.AccessRequest{ID: "legacy", TenantID: "ten-1", UserID: "usr-req", RequesterMembershipID: "mem-req",
		IdempotencyKey: "shared-key", RoleID: "role-std", Reason: "first request", DurationHours: 4}
	if err := arRepo.Store(t.Context(), &legacy); err != nil {
		t.Fatal(err)
	}
	replay, err := uc.SubmitRequest(first, legacy, "shared-key")
	if err != nil || replay.ID != legacy.ID {
		t.Fatalf("legacy owner replay failed: %v", err)
	}
	for range 2 {
		req, err := uc.SubmitRequest(second, domain.AccessRequest{RoleID: "role-std", Reason: "second request"}, "shared-key")
		if err != nil || req.ID == legacy.ID || req.RequesterMembershipID != "mem-mgr" || req.Reason != "second request" {
			t.Fatalf("unexpected request with another member's idempotency key: %v", err)
		}
	}
}

func TestAccessRequestPrivilegedRequiresL2AndStepUpMFA(t *testing.T) {
	uc, _, _, authZRepo, _ := setupARTestHarness(t)
	reqCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-req"})
	mgrCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr"})
	secNoMFA := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-sec"})
	staleMFA := time.Now().UTC().Add(-10 * time.Minute)
	secStaleMFA := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-sec", MFAVerifiedAt: &staleMFA})
	freshMFA := time.Now().UTC().Add(-1 * time.Minute)
	secFreshMFA := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-sec", MFAVerifiedAt: &freshMFA})

	req, err := uc.SubmitRequest(reqCtx, domain.AccessRequest{
		RoleID: "role-priv", Reason: "Security audit", DurationHours: 2,
	}, "sub-priv-1")
	if err != nil || req.CurrentStep != stepL2Security {
		t.Fatalf("expected privileged request step l2_security, got %+v err=%v", req, err)
	}

	if _, err := uc.ApproveRequest(mgrCtx, req.ID, "mgr-p1", "l1 only"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 when L1 manager approves privileged role, got %v", err)
	}
	if _, err := uc.ApproveRequest(secNoMFA, req.ID, "sec-nomfa", "no mfa"); !errors.Is(err, errs.ErrStepUpMFARequired) {
		t.Fatalf("expected Step-Up MFA required without MFA, got %v", err)
	}
	if _, err := uc.ApproveRequest(secStaleMFA, req.ID, "sec-stale", "stale mfa"); !errors.Is(err, errs.ErrStepUpMFARequired) {
		t.Fatalf("expected Step-Up MFA required with stale MFA (>5m), got %v", err)
	}

	// Primary outage fails closed 503
	authZRepo.err = errors.New("primary db down")
	if _, err := uc.RejectRequest(secFreshMFA, req.ID, "sec-down", "outage"); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected 503 fail-closed when Primary unavailable, got %v", err)
	}
	authZRepo.err = nil

	rej, err := uc.RejectRequest(secFreshMFA, req.ID, "sec-rej-1", "Insufficient ticket detail")
	if err != nil || rej.Status != statusRejected || rej.CurrentStep != stepCompleted {
		t.Fatalf("expected privileged reject to succeed with fresh Step-Up MFA, got %+v err=%v", rej, err)
	}
}

func TestAccessRequestDecisionRejectsUnprivilegedBeforeNotFoundOracle(t *testing.T) {
	uc, arRepo, _, authZRepo, _ := setupARTestHarness(t)
	authZRepo.states["ten-1:usr-cust"] = &domain.MemberAuthZState{
		MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
		TenantStatus: "active", MembershipStatus: "active",
		Permissions: []string{"ciam:profile:read"},
	}
	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	mgrCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr"})

	if _, err := uc.ApproveRequest(custCtx, "00000000-0000-0000-0000-000000000000", "oracle-app-1", "probe"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 ErrForbidden for customer probing missing request via approve, got %v", err)
	}
	if _, err := uc.RejectRequest(custCtx, "00000000-0000-0000-0000-000000000000", "oracle-rej-1", "probe"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 ErrForbidden for customer probing missing request via reject, got %v", err)
	}
	if _, err := uc.ApproveRequest(mgrCtx, "00000000-0000-0000-0000-000000000000", "mgr-missing-1", "missing"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 ErrNotFound for real approver on missing request, got %v", err)
	}

	// Delegated approver without global approve_l1/l2 still succeeds on a request delegated to them.
	delReq := &domain.AccessRequest{
		ID: "ar-delegated-1", TenantID: "ten-1", UserID: "usr-req", RequesterMembershipID: "mem-req",
		RoleID: "role-std", Reason: "Delegated approval check", DurationHours: 2, Status: "pending",
		CurrentStep: stepL1Manager, DelegateApproverID: ptrStr("usr-cust"),
	}
	if err := arRepo.Store(context.Background(), delReq); err != nil {
		t.Fatal(err)
	}
	approved, err := uc.ApproveRequest(custCtx, delReq.ID, "del-app-ok", "delegated ok")
	if err != nil || approved.Status != statusApproved {
		t.Fatalf("expected delegated approver to succeed on delegated request, got %+v err=%v", approved, err)
	}
}

func ptrStr(s string) *string { return &s }
