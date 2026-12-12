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
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type memSoDRepoP3 struct {
	mu          sync.Mutex
	rules       map[string]*domain.SoDRule
	activeRoles map[string][]string
}

func (m *memSoDRepoP3) ListInTenant(_ context.Context, tenantID string) ([]domain.SoDRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.SoDRule
	for _, r := range m.rules {
		if r.TenantID == tenantID {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (m *memSoDRepoP3) GetByIDInTenant(_ context.Context, tenantID, id string) (*domain.SoDRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.rules[id]; ok && r.TenantID == tenantID {
		cp := *r
		return &cp, nil
	}
	return nil, nil
}
func (m *memSoDRepoP3) Store(_ context.Context, r *domain.SoDRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *r
	m.rules[r.ID] = &cp
	return nil
}
func (m *memSoDRepoP3) Update(_ context.Context, r *domain.SoDRule) error {
	return m.Store(context.Background(), r)
}
func (m *memSoDRepoP3) Delete(_ context.Context, _, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rules, id)
	return nil
}
func (m *memSoDRepoP3) ListActiveRoleIDsForMembership(_ context.Context, membershipID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.activeRoles[membershipID]...), nil
}

type memARPhase3Repo struct {
	*memARRepo
	delegated map[string]string
	expired   []string
}

func (m *memARPhase3Repo) AdvanceStepConditional(_ context.Context, tenantID, id, expectedStep, nextStep string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.requests[id]
	if !ok || r.TenantID != tenantID || r.Status != "pending" || r.CurrentStep != expectedStep {
		return false, nil
	}
	r.CurrentStep = nextStep
	return true, nil
}

func (m *memARPhase3Repo) SetDelegateApprover(_ context.Context, tenantID, id, delegateApproverID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.requests[id]
	if !ok || r.TenantID != tenantID || r.Status != "pending" {
		return false, nil
	}
	d := delegateApproverID
	r.DelegateApproverID = &d
	m.delegated[id] = delegateApproverID
	return true, nil
}

func (m *memARPhase3Repo) ExpireOverdueJITAssignments(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cnt int64
	for _, r := range m.requests {
		if r.Status == "approved" && r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			r.Status = "expired"
			m.expired = append(m.expired, r.ID)
			cnt++
		}
	}
	return cnt, nil
}

type memAccessReviewRepoP3 struct {
	mu      sync.Mutex
	reviews map[string]*domain.AccessReview
}

func (m *memAccessReviewRepoP3) ListInTenant(_ context.Context, tid string) ([]domain.AccessReview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.AccessReview
	for _, r := range m.reviews {
		if r.TenantID == tid {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (m *memAccessReviewRepoP3) GetByIDInTenant(_ context.Context, tid, id string) (*domain.AccessReview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.reviews[id]; ok && r.TenantID == tid {
		cp := *r
		cp.Items = append([]domain.AccessReviewItem(nil), r.Items...)
		return &cp, nil
	}
	return nil, nil
}
func (m *memAccessReviewRepoP3) CreateCampaignWithTenantRoles(_ context.Context, rev *domain.AccessReview) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *rev
	cp.Items = []domain.AccessReviewItem{{
		ID: "rev-item-1", ReviewID: rev.ID, MembershipID: "mem-target", UserID: "usr-target", RoleID: "role-a", Decision: "pending",
	}}
	m.reviews[rev.ID] = &cp
	return nil
}
func (m *memAccessReviewRepoP3) GetItemInTenant(_ context.Context, tid, revID, itemID string) (*domain.AccessReviewItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.reviews[revID]
	if r == nil || r.TenantID != tid {
		return nil, nil
	}
	for _, it := range r.Items {
		if it.ID == itemID {
			cp := it
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *memAccessReviewRepoP3) CertifyItemConditional(_ context.Context, revID, itemID, reviewerID, decision string, decidedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.reviews[revID]
	if r == nil {
		return false, nil
	}
	for i := range r.Items {
		if r.Items[i].ID == itemID && r.Items[i].Decision == "pending" {
			r.Items[i].Decision = decision
			r.Items[i].ReviewerID = &reviewerID
			r.Items[i].DecidedAt = &decidedAt
			return true, nil
		}
	}
	return false, nil
}
func (m *memAccessReviewRepoP3) CompleteCampaignIfAllDecided(_ context.Context, revID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.reviews[revID]
	if r == nil {
		return false, nil
	}
	for _, it := range r.Items {
		if it.Decision == "pending" {
			return false, nil
		}
	}
	r.Status = "completed"
	return true, nil
}

type memSupportRecRepoP3 struct {
	mu   sync.Mutex
	reqs map[string]*domain.SupportRecoveryRequest
}

func (m *memSupportRecRepoP3) ListInTenant(_ context.Context, tid string) ([]domain.SupportRecoveryRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.SupportRecoveryRequest
	for _, r := range m.reqs {
		if r.TenantID == tid {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (m *memSupportRecRepoP3) GetByIDInTenant(_ context.Context, tid, id string) (*domain.SupportRecoveryRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.reqs[id]; ok && r.TenantID == tid {
		cp := *r
		return &cp, nil
	}
	return nil, nil
}
func (m *memSupportRecRepoP3) Create(_ context.Context, req *domain.SupportRecoveryRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *req
	m.reqs[req.ID] = &cp
	return nil
}
func (m *memSupportRecRepoP3) DecideConditional(_ context.Context, tid, id, checkerID, status string, decidedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reqs[id]
	if !ok || r.TenantID != tid || r.Status != "pending" {
		return false, nil
	}
	r.Status = status
	r.CheckerAdminID = &checkerID
	r.DecidedAt = &decidedAt
	return true, nil
}

type memPolicyRepoP3 struct {
	mu sync.Mutex
	p  map[string]*domain.Policy
}

func (m *memPolicyRepoP3) GetByID(_ context.Context, id string) (*domain.Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pol, ok := m.p[id]; ok {
		cp := *pol
		return &cp, nil
	}
	return nil, nil
}
func (m *memPolicyRepoP3) List(_ context.Context, tid string, activeOnly bool) ([]domain.Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.Policy
	for _, pol := range m.p {
		if pol.TenantID == tid && (!activeOnly || pol.IsActive) {
			out = append(out, *pol)
		}
	}
	return out, nil
}
func (m *memPolicyRepoP3) Store(_ context.Context, pol *domain.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *pol
	m.p[pol.ID] = &cp
	return nil
}
func (m *memPolicyRepoP3) Update(_ context.Context, pol *domain.Policy) error {
	return m.Store(context.Background(), pol)
}
func (m *memPolicyRepoP3) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.p, id)
	return nil
}

type memKillSwitchRepoP3 struct {
	mu   sync.Mutex
	reqs map[string]*domain.TenantKillSwitchRequest
}

func (m *memKillSwitchRepoP3) CreateKillSwitchRequest(_ context.Context, req *domain.TenantKillSwitchRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *req
	m.reqs[req.ID] = &cp
	return nil
}
func (m *memKillSwitchRepoP3) GetKillSwitchRequest(_ context.Context, tid, id string) (*domain.TenantKillSwitchRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.reqs[id]; ok && r.TenantID == tid {
		cp := *r
		return &cp, nil
	}
	return nil, nil
}
func (m *memKillSwitchRepoP3) ListKillSwitchRequests(_ context.Context, tid string) ([]domain.TenantKillSwitchRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.TenantKillSwitchRequest
	for _, r := range m.reqs {
		if r.TenantID == tid {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (m *memKillSwitchRepoP3) ApproveKillSwitchConditional(_ context.Context, tid, id, approverID string, executedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reqs[id]
	if !ok || r.TenantID != tid || r.Status != "pending" {
		return false, nil
	}
	r.Status = "executed"
	r.ApproverID = &approverID
	r.ExecutedAt = &executedAt
	return true, nil
}

type memSCIMRepoP3 struct {
	users       map[string]*domain.IAMUser
	memberships map[string]*domain.TenantMembership
	scimRemoved []string
}

func (m *memSCIMRepoP3) ListWorkforceUsersInTenant(_ context.Context, tid string, _, _ int) ([]domain.IAMUser, int, error) {
	var out []domain.IAMUser
	for _, u := range m.users {
		if mem := m.memberships[u.ID]; mem != nil && mem.TenantID == tid {
			out = append(out, *u)
		}
	}
	return out, len(out), nil
}
func (m *memSCIMRepoP3) GetWorkforceUserInTenant(_ context.Context, tid, uid string) (*domain.IAMUser, *domain.TenantMembership, error) {
	u := m.users[uid]
	mem := m.memberships[uid]
	if u == nil || mem == nil || mem.TenantID != tid {
		return nil, nil, nil
	}
	return u, mem, nil
}
func (m *memSCIMRepoP3) DeleteSCIMRolesForMembership(_ context.Context, membershipID string, _ bool) error {
	m.scimRemoved = append(m.scimRemoved, membershipID)
	return nil
}

type memTenantFullRepoP3 struct {
	tenants     map[string]*domain.Tenant
	idpByHash   map[string]*domain.TenantIDPConfig
	idpByAlias  map[string]*domain.TenantIDPConfig
	memberships map[string]*domain.TenantMembership
}

func (m *memTenantFullRepoP3) CreateTenant(_ context.Context, t *domain.Tenant) error {
	m.tenants[t.ID] = t
	return nil
}
func (m *memTenantFullRepoP3) GetTenantByID(_ context.Context, id string) (*domain.Tenant, error) {
	return m.tenants[id], nil
}
func (m *memTenantFullRepoP3) GetTenantBySlug(_ context.Context, slug string) (*domain.Tenant, error) {
	for _, t := range m.tenants {
		if t.Slug == slug {
			return t, nil
		}
	}
	return nil, nil
}
func (m *memTenantFullRepoP3) UpdateSecurityPolicy(context.Context, string, string) (int64, error) {
	return 2, nil
}
func (m *memTenantFullRepoP3) UpdateTenantStatus(_ context.Context, tid, status string) (int64, error) {
	if t, ok := m.tenants[tid]; ok {
		t.Status = status
		t.TenantAuthZVersion++
		return t.TenantAuthZVersion, nil
	}
	return 1, nil
}
func (m *memTenantFullRepoP3) UpdateTenantProfile(context.Context, string, string, string) error {
	return nil
}
func (m *memTenantFullRepoP3) ListTenants(context.Context, bool) ([]domain.Tenant, error) {
	return nil, nil
}
func (m *memTenantFullRepoP3) GetIDPConfig(_ context.Context, tid, alias string) (*domain.TenantIDPConfig, error) {
	return m.idpByAlias[tid+":"+alias], nil
}
func (m *memTenantFullRepoP3) UpsertIDPConfig(_ context.Context, cfg *domain.TenantIDPConfig) error {
	m.idpByAlias[cfg.TenantID+":"+cfg.ProviderAlias] = cfg
	return nil
}
func (m *memTenantFullRepoP3) CreateMembership(_ context.Context, mem *domain.TenantMembership) error {
	m.memberships[mem.UserID] = mem
	return nil
}
func (m *memTenantFullRepoP3) GetMembership(_ context.Context, tid, uid string) (*domain.TenantMembership, error) {
	if mem := m.memberships[uid]; mem != nil && mem.TenantID == tid {
		return mem, nil
	}
	return nil, nil
}
func (m *memTenantFullRepoP3) BumpMembershipAuthZVersion(_ context.Context, memID string) (int64, error) {
	for _, mem := range m.memberships {
		if mem.ID == memID {
			mem.AuthZVersion++
			return mem.AuthZVersion, nil
		}
	}
	return 1, nil
}
func (m *memTenantFullRepoP3) UpdateMembershipStatusAndBumpEpoch(_ context.Context, memID, status, dept string) (int64, error) {
	for _, mem := range m.memberships {
		if mem.ID == memID {
			mem.Status = status
			if dept != "" {
				mem.Department = dept
			}
			mem.AuthZVersion++
			return mem.AuthZVersion, nil
		}
	}
	return 1, nil
}
func (m *memTenantFullRepoP3) UpsertSCIMConfig(_ context.Context, tid, alias, hash, allowJSON string) (*domain.TenantIDPConfig, error) {
	cfg := &domain.TenantIDPConfig{ID: "scim-1", TenantID: tid, ProviderAlias: alias, Protocol: "scim", IPAllowlistJSON: allowJSON, IsActive: true}
	m.idpByHash[hash] = cfg
	return cfg, nil
}
func (m *memTenantFullRepoP3) FindIDPConfigBySCIMTokenHash(_ context.Context, hash string) (*domain.TenantIDPConfig, error) {
	return m.idpByHash[hash], nil
}

func TestPhase3SoDJITDelegationAccessReviewAndSupportRecovery(t *testing.T) {
	mr := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = cli.Close() })
	sessStore := redis.NewSessionStore(cli)
	epochPub := NewAuthZEpochPublisher(sessStore, nil, nil)

	roleRepo := &mockRoleRepo{
		roles: map[string]*domain.Role{
			"role-a": {ID: "role-a", TenantID: "ten-1", Name: "kyc_maker", Permissions: []string{"kyc:verification:decide_l1"}},
			"role-b": {ID: "role-b", TenantID: "ten-1", Name: "kyc_checker", Permissions: []string{"kyc:verification:decide_l2"}},
		},
		memberships: map[string]testMembership{
			"mem-target": {id: "mem-target", tenantID: "ten-1", userID: "usr-target"},
			"mem-req":    {id: "mem-req", tenantID: "ten-1", userID: "usr-req"},
			"mem-mgr":    {id: "mem-mgr", tenantID: "ten-1", userID: "usr-mgr"},
			"mem-del":    {id: "mem-del", tenantID: "ten-1", userID: "usr-del"},
			"mem-sec":    {id: "mem-sec", tenantID: "ten-1", userID: "usr-sec"},
		},
		userRoles: map[string]string{"mem-req:role-a": "assigned"},
	}
	sodRepo := &memSoDRepoP3{
		rules:       map[string]*domain.SoDRule{},
		activeRoles: map[string][]string{"mem-req": {"role-a"}},
	}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-req":    {MembershipID: "mem-req", TenantID: "ten-1", UserID: "usr-req", MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"iga:request:create", "rbac:sod:manage", "rbac:role:assign", "kyc:verification:decide_l2"}},
			"ten-1:usr-mgr":    {MembershipID: "mem-mgr", TenantID: "ten-1", UserID: "usr-mgr", MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"iga:request:approve_l1", "iga:review:manage", "iga:review:certify", "support:recovery:initiate", "support:recovery:approve"}},
			"ten-1:usr-del":    {MembershipID: "mem-del", TenantID: "ten-1", UserID: "usr-del", MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"support:recovery:approve"}},
			"ten-1:usr-sec":    {MembershipID: "mem-sec", TenantID: "ten-1", UserID: "usr-sec", MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"iga:request:approve_l2"}},
			"ten-1:usr-target": {MembershipID: "mem-target", TenantID: "ten-1", UserID: "usr-target", MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active", Permissions: []string{}},
		},
	}

	reqCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-req"})
	mgrCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr"})
	freshMFA := time.Now().UTC().Add(-1 * time.Minute)
	secFreshCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-sec", MFAVerifiedAt: &freshMFA})
	delCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-del", MFAVerifiedAt: &freshMFA})

	// 1. SoD Rule: block direct conflicting role assignment; require_security_approval triggers L1->L2 JIT
	sodUC := NewSoDUsecase(sodRepo, roleRepo, &mockUnitOfWork{})
	rule, err := sodUC.Create(reqCtx, domain.SoDRule{
		RuleCode: "SOD-10", RoleAID: "role-a", RoleBID: "role-b", EnforcementMode: "block", Reason: "Maker vs checker separation",
	})
	if err != nil {
		t.Fatal(err)
	}
	roleUC := NewRoleUsecaseWithDeps(RoleUsecaseDeps{
		RoleRepo: roleRepo, AuthZRepo: authZRepo, SoDRepo: sodRepo, UoW: &mockUnitOfWork{}, EpochPublisher: epochPub,
	})
	if err := roleUC.AssignRole(reqCtx, "usr-req", "role-b", "usr-mgr"); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected SoD conflict on direct conflicting role assignment, got %v", err)
	}
	// Flip SoD to require_security_approval -> allows MultiStage JIT (L1 -> delegate -> L2 + expiry sweep)
	if _, err := sodUC.Update(reqCtx, rule.ID, "require_security_approval", "Requires L1+L2", nil); err != nil {
		t.Fatal(err)
	}
	arRepo := &memARPhase3Repo{memARRepo: newMemARRepo(), delegated: map[string]string{}}
	arUC := NewAccessRequestUsecaseWithDeps(AccessRequestUsecaseDeps{
		ARRepo: arRepo, RoleRepo: roleRepo, AuthZRepo: authZRepo, SoDRepo: sodRepo,
		AuthZ: NewAuthZUsecase(authZRepo, sessStore, nil, nil), IdemRepo: &memIdemRepo{}, UoW: &mockUnitOfWork{}, EpochPublisher: epochPub,
	}).(domain.AccessRequestPhase3Usecase)

	ar, err := arUC.(domain.AccessRequestUsecase).SubmitRequest(reqCtx, domain.AccessRequest{
		RoleID: "role-b", Reason: "Emergency review", DurationHours: 1, MultiStage: true,
	}, "ar-p3-1")
	if err != nil || ar.CurrentStep != "l1_manager" {
		t.Fatalf("expected l1_manager initial step, got %+v err=%v", ar, err)
	}
	if _, err := arUC.DelegateRequest(mgrCtx, ar.ID, "usr-del"); err != nil {
		t.Fatalf("expected delegate to usr-del to succeed, got %v", err)
	}
	// Delegated approver completes L1 -> moves to l2_security (not approved yet)
	l1Approved, err := arUC.(domain.AccessRequestUsecase).ApproveRequest(delCtx, ar.ID, "del-app-1", "L1 ok")
	if err != nil || l1Approved.Status != "pending" || l1Approved.CurrentStep != "l2_security" {
		t.Fatalf("expected L1 advance to l2_security, got %+v err=%v", l1Approved, err)
	}
	// L2 completes with fresh Step-Up MFA -> approved!
	finalAR, err := arUC.(domain.AccessRequestUsecase).ApproveRequest(secFreshCtx, ar.ID, "sec-app-2", "L2 ok")
	if err != nil || finalAR.Status != "approved" {
		t.Fatalf("expected final L2 approval, got %+v err=%v", finalAR, err)
	}
	// Expiry sweeper removes expired grant & bumps epoch
	past := time.Now().UTC().Add(-time.Minute)
	arRepo.requests[ar.ID].ExpiresAt = &past
	expiredCount, err := arUC.ExpireOverdueJIT(context.Background())
	if err != nil || expiredCount != 1 {
		t.Fatalf("expected 1 expired JIT grant revoked, got %d err=%v", expiredCount, err)
	}

	// 2. Access Reviews: customer denied List (SEC-01), manager allowed List, campaign -> self-certify blocked -> revoke completes campaign & bumps epoch
	revRepo := &memAccessReviewRepoP3{reviews: map[string]*domain.AccessReview{}}
	revUC := NewAccessReviewUsecase(revRepo, roleRepo, authZRepo, &memIdemRepo{}, &mockAuditRepo{}, epochPub, &mockUnitOfWork{})
	targetCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-target"})
	if _, err := revUC.List(targetCtx); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 for unprivileged user listing access reviews, got %v", err)
	}
	camp, err := revUC.CreateCampaign(mgrCtx, "Q4 Access Review", 7)
	if err != nil || len(camp.Items) != 1 {
		t.Fatalf("expected campaign with 1 item, got %+v err=%v", camp, err)
	}
	if list, err := revUC.List(mgrCtx); err != nil || len(list) != 1 {
		t.Fatalf("expected manager to list 1 access review, got %d err=%v", len(list), err)
	}
	if _, err := revUC.CertifyItem(targetCtx, camp.ID, "rev-item-1", "keep", "self-cert"); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected self-certification blocked with SoD error, got %v", err)
	}
	doneCamp, err := revUC.CertifyItem(mgrCtx, camp.ID, "rev-item-1", "revoke", "cert-rev-1")
	if err != nil || doneCamp.Status != "completed" {
		t.Fatalf("expected completed access review campaign, got %+v err=%v", doneCamp, err)
	}

	// 3. Support Recovery Maker-Checker (SEC-01 List guard + SOD-01 + Step-Up MFA)
	recRepo := &memSupportRecRepoP3{reqs: map[string]*domain.SupportRecoveryRequest{}}
	userRepo := &mockUserRepo{users: map[string]*domain.IAMUser{"usr-target": {ID: "usr-target", TenantID: "ten-1"}}}
	recUC := NewSupportRecoveryUsecase(recRepo, userRepo, roleRepo, authZRepo, nil, sessStore, &memIdemRepo{}, &mockAuditRepo{}, &mockUnitOfWork{})
	if _, err := recUC.List(targetCtx); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 for unprivileged user listing support recovery requests, got %v", err)
	}
	recReq, err := recUC.Initiate(mgrCtx, "usr-target", "TICKET-42", "Lost phone MFA reset")
	if err != nil {
		t.Fatal(err)
	}
	if list, err := recUC.List(delCtx); err != nil || len(list) != 1 {
		t.Fatalf("expected checker to list 1 recovery request, got %d err=%v", len(list), err)
	}
	mgrFresh := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-mgr", MFAVerifiedAt: &freshMFA})
	if _, err := recUC.Approve(mgrFresh, recReq.ID, "maker-same"); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected SOD-01 maker==checker rejection, got %v", err)
	}
	delNoMFA := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-del"})
	if _, err := recUC.Approve(delNoMFA, recReq.ID, "chk-nomfa"); !errors.Is(err, errs.ErrStepUpMFARequired) {
		t.Fatalf("expected STEP_UP_MFA_REQUIRED on support recovery approval, got %v", err)
	}
	approvedRec, err := recUC.Approve(delCtx, recReq.ID, "chk-ok")
	if err != nil || approvedRec.Status != "approved" {
		t.Fatalf("expected approved support recovery, got %+v err=%v", approvedRec, err)
	}
}

func TestPhase3CELValidationKillSwitchAndSCIM(t *testing.T) {
	mr := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = cli.Close() })
	sessStore := redis.NewSessionStore(cli)
	epochPub := NewAuthZEpochPublisher(sessStore, nil, nil)

	// 1. CEL policy validation & enforcementMode authorization
	polRepo := &memPolicyRepoP3{p: map[string]*domain.Policy{}}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:admin-1": {MembershipID: "m1", TenantID: "ten-1", UserID: "admin-1", TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"authz:policy:manage", "tenant:killswitch:execute"}},
			"ten-1:admin-2": {MembershipID: "m2", TenantID: "ten-1", UserID: "admin-2", TenantStatus: "active", MembershipStatus: "active", Permissions: []string{"authz:policy:manage", "authz:policy:enforce", "tenant:killswitch:execute", "platform:breakglass:execute"}},
		},
	}
	polUC := NewPolicyUsecaseWithDeps(polRepo, nil, authZRepo, &mockUnitOfWork{}, epochPub)
	a1Ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "admin-1"})
	if _, err := polUC.CreatePolicy(a1Ctx, domain.Policy{
		Name: "p1", Effect: "allow", ResourcePattern: "kyc/*", ActionPattern: "read", EnforcementMode: "enforced",
	}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 enforcing policy without authz:policy:enforce, got %v", err)
	}
	a2Ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "admin-2"})
	pol, err := polUC.CreatePolicy(a2Ctx, domain.Policy{
		Name: "p1", Effect: "allow", ResourcePattern: "kyc/*", ActionPattern: "read", CELExpression: `resource == "kyc/docs"`, EnforcementMode: "enforced",
	})
	if err != nil {
		t.Fatal(err)
	}
	valRes, err := polUC.(domain.PolicyPhase3Usecase).ValidatePolicy(a2Ctx, pol.ID, "admin-2", "kyc/docs", "read")
	if err != nil || !valRes.Valid || !valRes.Matched || valRes.DryRunDecision != "allow" {
		t.Fatalf("expected CEL validation matched allow, got %+v err=%v", valRes, err)
	}

	// 2. 4-Eyes Tenant Kill-Switch + consumer protection
	tRepo := &memTenantFullRepoP3{
		tenants: map[string]*domain.Tenant{
			"ten-cust": {ID: "ten-cust", Slug: "folksart_consumer", Status: "active"},
			"ten-1":    {ID: "ten-1", Slug: "acme", Status: "active"},
		},
		idpByHash: map[string]*domain.TenantIDPConfig{}, idpByAlias: map[string]*domain.TenantIDPConfig{},
		memberships: map[string]*domain.TenantMembership{},
	}
	ksRepo := &memKillSwitchRepoP3{reqs: map[string]*domain.TenantKillSwitchRequest{}}
	tUC := NewTenantUsecase(tRepo, sessStore, nil, "folksart_consumer").WithKillSwitchDeps(ksRepo, authZRepo, &mockAuditRepo{}, &mockUnitOfWork{})

	fresh := time.Now().UTC().Add(-1 * time.Minute)
	a1Fresh := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "admin-1", MFAVerifiedAt: &fresh})
	a2Fresh := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "admin-2", MFAVerifiedAt: &fresh})
	if _, err := tUC.ExecuteOrInitiateKillSwitch(a1Fresh, "ten-cust", "session_only", "block", false, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected default consumer tenant protected against kill-switch, got %v", err)
	}
	ksReq, err := tUC.ExecuteOrInitiateKillSwitch(a1Fresh, "ten-1", "full_tenant", "Security incident", false, "")
	if err != nil || ksReq.Status != "pending" {
		t.Fatalf("expected 4-eyes kill-switch pending, got %+v err=%v", ksReq, err)
	}
	if _, err := tUC.ExecuteOrInitiateKillSwitch(a1Fresh, "ten-1", "", "", false, ksReq.ID); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected same admin blocked on 4-eyes kill-switch, got %v", err)
	}
	ksExec, err := tUC.ExecuteOrInitiateKillSwitch(a2Fresh, "ten-1", "", "", false, ksReq.ID)
	if err != nil || ksExec.Status != "executed" || tRepo.tenants["ten-1"].Status != "suspended" {
		t.Fatalf("expected 2nd admin execution, got %+v status=%s err=%v", ksExec, tRepo.tenants["ten-1"].Status, err)
	}

	// 3. SCIM token rotation, IP allowlist check, and deprovision revoking SCIM-only roles
	tRepo.tenants["ten-1"].Status = "active"
	rawSCIM, _, err := tUC.UpsertSCIMConfig(a2Fresh, "ten-1", "scim", []string{"10.0.0.0/8"})
	if err != nil || rawSCIM == "" {
		t.Fatalf("expected SCIM token generated, got err=%v", err)
	}
	scimRepo := &memSCIMRepoP3{
		users: map[string]*domain.IAMUser{
			"usr-scim": {ID: "usr-scim", TenantID: "ten-1", Name: "Bob", Username: "bob@acme.test", Status: "Active"},
		},
		memberships: map[string]*domain.TenantMembership{
			"usr-scim": {ID: "mem-scim", TenantID: "ten-1", UserID: "usr-scim", Status: "active", AuthZVersion: 1},
		},
	}
	tRepo.memberships["usr-scim"] = scimRepo.memberships["usr-scim"]
	kms, _ := security.NewLocalKMS("test-scim-kms-secret")
	scimUC := NewSCIMUsecase(tRepo, scimRepo, &mockUserRepo{users: scimRepo.users}, &mockRoleRepo{}, authZRepo, nil, sessStore, epochPub, kms, []byte("blind-index-32-byte-secret-value!"), &mockUnitOfWork{})
	if _, err := scimUC.AuthenticateSCIM(context.Background(), rawSCIM, "192.168.1.5"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected IP outside SCIM allowlist rejected 403, got %v", err)
	}
	tid, err := scimUC.AuthenticateSCIM(context.Background(), rawSCIM, "10.1.2.3")
	if err != nil || tid != "ten-1" {
		t.Fatalf("expected SCIM auth within CIDR to succeed, got tid=%s err=%v", tid, err)
	}
	activeFalse := false
	res, err := scimUC.PatchOrPutUser(context.Background(), "ten-1", "usr-scim", &activeFalse, "", "", false)
	if err != nil || res.Active || len(scimRepo.scimRemoved) != 1 || tRepo.memberships["usr-scim"].AuthZVersion != 2 {
		t.Fatalf("expected SCIM deactivation to revoke SCIM roles and bump epoch, got res=%+v removed=%v err=%v", res, scimRepo.scimRemoved, err)
	}
}
