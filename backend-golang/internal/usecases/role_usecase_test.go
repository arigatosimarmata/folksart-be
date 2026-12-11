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
)

type testMembership struct {
	id       string
	tenantID string
	userID   string
}

type mockRoleRepo struct {
	mu          sync.Mutex
	roles       map[string]*domain.Role
	memberships map[string]testMembership
	userRoles   map[string]string
	assignedBy  map[string]string
	memberVer   map[string]int64
	tenantVer   map[string]int64
	roleVer     map[string]int64
}

func (m *mockRoleRepo) GetByID(_ context.Context, id string) (*domain.Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.roles[id]; ok {
		cp := *r
		cp.Permissions = append([]string(nil), r.Permissions...)
		return &cp, nil
	}
	return nil, nil
}

func (m *mockRoleRepo) GetByName(_ context.Context, name string) (*domain.Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.roles {
		if r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockRoleRepo) GetByNameInTenant(_ context.Context, tenantID, name string) (*domain.Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.roles {
		if r.TenantID == tenantID && r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockRoleRepo) List(_ context.Context, tenantID string) ([]domain.Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []domain.Role
	for _, r := range m.roles {
		if tenantID == "" || r.TenantID == tenantID {
			cp := *r
			cp.Permissions = append([]string(nil), r.Permissions...)
			list = append(list, cp)
		}
	}
	return list, nil
}

func (m *mockRoleRepo) Store(_ context.Context, role *domain.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *role
	cp.Permissions = append([]string(nil), role.Permissions...)
	m.roles[role.ID] = &cp
	return nil
}

func (m *mockRoleRepo) Update(ctx context.Context, role *domain.Role) error {
	_, _, err := m.UpdateAndBumpTenantEpoch(ctx, role)
	return err
}

func (m *mockRoleRepo) UpdateAndBumpTenantEpoch(_ context.Context, role *domain.Role) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.roles[role.ID]
	if !ok || cur.TenantID != role.TenantID || cur.IsSystem {
		return 0, 0, errs.ErrNotFound
	}
	cp := *role
	cp.Permissions = append([]string(nil), cur.Permissions...)
	m.roles[role.ID] = &cp
	if m.tenantVer == nil {
		m.tenantVer = map[string]int64{}
	}
	if m.roleVer == nil {
		m.roleVer = map[string]int64{}
	}
	m.tenantVer[role.TenantID]++
	m.roleVer[role.ID]++
	return m.tenantVer[role.TenantID], m.roleVer[role.ID], nil
}

func (m *mockRoleRepo) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.roles, id)
	return nil
}

func (m *mockRoleRepo) DeleteAndBumpTenantEpoch(_ context.Context, tenantID, roleID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.roles[roleID]
	if !ok || cur.TenantID != tenantID || cur.IsSystem {
		return 0, errs.ErrNotFound
	}
	delete(m.roles, roleID)
	if m.tenantVer == nil {
		m.tenantVer = map[string]int64{}
	}
	m.tenantVer[tenantID]++
	return m.tenantVer[tenantID], nil
}

func (m *mockRoleRepo) ResolveTenantMembership(_ context.Context, tenantID, targetID string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mem, ok := m.memberships[targetID]; ok && mem.tenantID == tenantID {
		return mem.id, mem.userID, nil
	}
	for _, mem := range m.memberships {
		if mem.tenantID == tenantID && mem.userID == targetID {
			return mem.id, mem.userID, nil
		}
	}
	return "", "", errs.ErrNotFound
}

func (m *mockRoleRepo) AssignRoleToUser(ctx context.Context, ur *domain.UserRole) error {
	_, err := m.AssignRoleAndBumpMemberEpoch(ctx, ur)
	return err
}

func (m *mockRoleRepo) AssignRoleAndBumpMemberEpoch(ctx context.Context, ur *domain.UserRole) (int64, error) {
	m.mu.Lock()
	r, ok := m.roles[ur.RoleID]
	m.mu.Unlock()
	if !ok || r.TenantID != ur.TenantID {
		return 0, errs.ErrNotFound
	}
	target := ur.MembershipID
	if target == "" {
		target = ur.UserID
	}
	memID, uid, err := m.ResolveTenantMembership(ctx, ur.TenantID, target)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userRoles[uid] = ur.RoleID
	if m.assignedBy == nil {
		m.assignedBy = map[string]string{}
	}
	m.assignedBy[uid] = ur.AssignedBy
	if m.memberVer == nil {
		m.memberVer = map[string]int64{}
	}
	m.memberVer[memID]++
	return m.memberVer[memID], nil
}

func (m *mockRoleRepo) RemoveRoleFromUser(_ context.Context, userID, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.userRoles, userID)
	return nil
}

func (m *mockRoleRepo) RemoveRoleAndBumpMemberEpoch(ctx context.Context, tenantID, targetID, roleID string) (string, string, int64, error) {
	m.mu.Lock()
	r, ok := m.roles[roleID]
	m.mu.Unlock()
	if !ok || r.TenantID != tenantID {
		return "", "", 0, errs.ErrNotFound
	}
	memID, uid, err := m.ResolveTenantMembership(ctx, tenantID, targetID)
	if err != nil {
		return "", "", 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.userRoles, uid)
	if m.memberVer == nil {
		m.memberVer = map[string]int64{}
	}
	m.memberVer[memID]++
	return memID, uid, m.memberVer[memID], nil
}

func (m *mockRoleRepo) GetUserRoles(_ context.Context, _ string) ([]domain.Role, error) {
	return []domain.Role{}, nil
}

type mockPermRepo struct {
	roleRepo *mockRoleRepo
	perms    []domain.Permission
	assigned map[string][]string
}

func (m *mockPermRepo) List(_ context.Context) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) GetByRoleID(_ context.Context, _ string) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) AssignPermissionToRole(_ context.Context, roleID, permissionID string) error {
	if m.assigned == nil {
		m.assigned = map[string][]string{}
	}
	m.assigned[roleID] = append(m.assigned[roleID], permissionID)
	return nil
}

func (m *mockPermRepo) ReplaceRolePermissions(_ context.Context, roleID string, permissions []string) error {
	if m.assigned == nil {
		m.assigned = map[string][]string{}
	}
	cp := append([]string(nil), permissions...)
	m.assigned[roleID] = cp
	if m.roleRepo != nil {
		m.roleRepo.mu.Lock()
		if r, ok := m.roleRepo.roles[roleID]; ok {
			r.Permissions = cp
		}
		m.roleRepo.mu.Unlock()
	}
	return nil
}

type mockRoleAuthZRepo struct {
	states map[string]*domain.MemberAuthZState
	err    error
}

func (m *mockRoleAuthZRepo) LoadMemberAuthZStatePrimary(_ context.Context, tenantID, userID string) (*domain.MemberAuthZState, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.states[tenantID+":"+userID], nil
}

func (m *mockRoleAuthZRepo) LockMemberAuthZStatePrimary(_ context.Context, tenantID, userID string, _ bool, _ string) (*domain.MemberAuthZState, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.states[tenantID+":"+userID], nil
}

func (m *mockRoleAuthZRepo) ListAuthZEpochsPrimary(_ context.Context) ([]domain.TenantEpochState, []domain.MemberEpochState, error) {
	if m.err != nil {
		return nil, nil, m.err
	}
	return nil, nil, nil
}

func (m *mockRoleAuthZRepo) BumpTenantAuthZVersion(_ context.Context, _ string) (int64, error) {
	return 2, m.err
}

func (m *mockRoleAuthZRepo) AssignRole(_ context.Context, _, _, _, _ string, _ *time.Time) error {
	return nil
}

func TestRoleUsecaseListAndCreate(t *testing.T) {
	rr := &mockRoleRepo{
		roles: map[string]*domain.Role{},
		memberships: map[string]testMembership{
			"mem-ten1-1":  {id: "mem-ten1-1", tenantID: "ten-1", userID: "usr-1"},
			"mem-ten1-1b": {id: "mem-ten1-1b", tenantID: "ten-1", userID: "usr-1b"},
			"mem-ten2-1":  {id: "mem-ten2-1", tenantID: "ten-2", userID: "usr-ten2"},
		},
		userRoles:  make(map[string]string),
		assignedBy: make(map[string]string),
		tenantVer:  map[string]int64{"ten-1": 1, "ten-2": 1},
	}
	pr := &mockPermRepo{
		roleRepo: rr,
		perms: []domain.Permission{
			{ID: "perm-1", Code: "rbac:role:read", Description: "Read roles"},
			{ID: "perm-2", Code: "rbac:role:manage", Description: "Manage roles"},
			{ID: "perm-3", Code: "rbac:role:assign", Description: "Assign roles"},
			{ID: "perm-4", Code: "audit:log:read", Description: "Read audit logs"},
			{ID: "perm-5", Code: "audit:report:export", Description: "Export reports"},
			{ID: "perm-6", Code: "iga:request:approve_l2", Description: "Unheld perm"},
			{ID: "perm-7", Code: "tenant:killswitch:execute", Description: "Platform killswitch"},
		},
	}
	az := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-admin": {
				MembershipID: "mem-admin-1", TenantID: "ten-1", UserID: "usr-admin",
				MemberVersion: 2, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read", "audit:report:export"},
			},
			"ten-1:usr-manage-only": {
				MembershipID: "mem-mgr-1", TenantID: "ten-1", UserID: "usr-manage-only",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "audit:log:read"},
			},
		},
	}
	u := NewRoleUsecaseWithDeps(RoleUsecaseDeps{
		RoleRepo:  rr,
		PermRepo:  pr,
		AuthZRepo: az,
	})
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:             "usr-admin",
		TenantID:           "ten-1",
		AuthZTenantVersion: 1,
		AuthZMemberVersion: 2,
	})

	// Unknown permission rejected by catalog validation
	if _, err := u.CreateRole(ctx, domain.Role{Name: "bad_catalog", Permissions: []string{"unknown:perm:read"}}); !errors.Is(err, errs.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest for unknown catalog perm, got %v", err)
	}
	// Delegating unheld permission rejected
	if _, err := u.CreateRole(ctx, domain.Role{Name: "over_priv", Permissions: []string{"iga:request:approve_l2"}}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unheld permission delegation, got %v", err)
	}
	// Delegating platform permission rejected for regular tenant admin
	if _, err := u.CreateRole(ctx, domain.Role{Name: "plat_esc", Permissions: []string{"tenant:killswitch:execute"}}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for platform permission delegation, got %v", err)
	}
	// Stale version fails closed (503)
	staleCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID: "usr-admin", TenantID: "ten-1", AuthZMemberVersion: 99,
	})
	if _, err := u.CreateRole(staleCtx, domain.Role{Name: "stale_ver", Permissions: []string{"audit:log:read"}}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable on stale version, got %v", err)
	}

	role, err := u.CreateRole(ctx, domain.Role{
		Name:        "compliance_auditor",
		Description: "Audit only role",
		Permissions: []string{"audit:log:read"},
	})
	if err != nil || role == nil || role.DisplayName != "compliance_auditor" || role.TenantID != "ten-1" {
		t.Fatalf("unexpected create role result=%+v err=%v", role, err)
	}

	if _, err := u.CreateRole(ctx, domain.Role{Name: "compliance_auditor"}); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate role, got %v", err)
	}

	got, err := u.GetRole(ctx, role.ID)
	if err != nil || got.Name != "compliance_auditor" {
		t.Fatalf("expected GetRole success, got %+v err=%v", got, err)
	}

	updated, err := u.UpdateRole(ctx, role.ID, domain.Role{
		DisplayName: "Senior Auditor",
		Description: "Updated description",
		Permissions: []string{"audit:log:read", "audit:report:export"},
	}, true)
	if err != nil || updated.DisplayName != "Senior Auditor" || len(pr.assigned[role.ID]) != 2 {
		t.Fatalf("unexpected UpdateRole result=%+v assigned=%v err=%v", updated, pr.assigned[role.ID], err)
	}

	otherCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{UserID: "usr-other", TenantID: "ten-2"})
	if _, err := u.GetRole(otherCtx, role.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant GetRole, got %v", err)
	}

	rr.roles["sys-1"] = &domain.Role{ID: "sys-1", TenantID: "ten-1", Name: "tenant_admin", IsSystem: true}
	if _, err := u.UpdateRole(ctx, "sys-1", domain.Role{DisplayName: "Hacked"}, false); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden updating system role, got %v", err)
	}
	if err := u.DeleteRole(ctx, "sys-1"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden deleting system role, got %v", err)
	}

	roles, err := u.ListRoles(ctx)
	if err != nil || len(roles) != 2 {
		t.Fatalf("expected 2 roles in ten-1, got %d err=%v", len(roles), err)
	}

	// ListPermissions excludes platform permission for regular tenant admin
	perms, err := u.ListPermissions(ctx)
	if err != nil || len(perms) != 6 {
		t.Fatalf("expected 6 non-platform permissions for tenant admin, got %d err=%v", len(perms), err)
	}

	if err := u.AssignRole(context.Background(), "usr-1", role.ID, ""); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized assigning role without actor context, got %v", err)
	}
	// Manage-only actor cannot assign
	mgrCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{UserID: "usr-manage-only", TenantID: "ten-1"})
	if err := u.AssignRole(mgrCtx, "usr-1", role.ID, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when manage-only actor tries AssignRole, got %v", err)
	}

	// Spoofed operator payload is ignored; AssignedBy records authenticated actor
	if err := u.AssignRole(ctx, "usr-1", role.ID, "spoofed-operator"); err != nil {
		t.Errorf("unexpected assign role by user_id error: %v", err)
	}
	if rr.assignedBy["usr-1"] != "usr-admin" {
		t.Fatalf("expected AssignedBy=usr-admin (ignoring spoofed operator), got %q", rr.assignedBy["usr-1"])
	}
	if err := u.AssignRole(ctx, "mem-ten1-1b", role.ID, ""); err != nil || rr.userRoles["usr-1b"] != role.ID {
		t.Errorf("expected same-tenant assign by membership_id to succeed, err=%v userRoles=%v", err, rr.userRoles)
	}
	if err := u.AssignRole(ctx, "usr-ten2", role.ID, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound assigning ten-1 role to ten-2 user_id, got %v", err)
	}
	if err := u.AssignRole(ctx, "mem-ten2-1", role.ID, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound assigning ten-1 role to ten-2 membership_id, got %v", err)
	}
	if _, mutated := rr.userRoles["usr-ten2"]; mutated {
		t.Fatalf("cross-tenant target usr-ten2 was mutated: %v", rr.userRoles)
	}

	if err := u.RemoveRole(ctx, "usr-1", role.ID, ""); err != nil {
		t.Fatalf("unexpected RemoveRole error: %v", err)
	}
	if _, stillSet := rr.userRoles["usr-1"]; stillSet {
		t.Fatalf("expected usr-1 role removed")
	}

	if err := u.DeleteRole(ctx, role.ID); err != nil {
		t.Fatalf("unexpected DeleteRole error: %v", err)
	}
	if _, err := u.GetRole(ctx, role.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
