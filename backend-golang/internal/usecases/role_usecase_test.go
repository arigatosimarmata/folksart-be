package usecases

import (
	"context"
	"errors"
	"testing"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type mockRoleRepo struct {
	roles     map[string]*domain.Role
	userRoles map[string]string
}

func (m *mockRoleRepo) GetByID(ctx context.Context, id string) (*domain.Role, error) {
	if r, ok := m.roles[id]; ok {
		cp := *r
		return &cp, nil
	}
	return nil, nil
}

func (m *mockRoleRepo) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockRoleRepo) GetByNameInTenant(ctx context.Context, tenantID, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.TenantID == tenantID && r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockRoleRepo) List(ctx context.Context, tenantID string) ([]domain.Role, error) {
	var list []domain.Role
	for _, r := range m.roles {
		if tenantID == "" || r.TenantID == tenantID {
			list = append(list, *r)
		}
	}
	return list, nil
}

func (m *mockRoleRepo) Store(ctx context.Context, role *domain.Role) error {
	cp := *role
	m.roles[role.ID] = &cp
	return nil
}

func (m *mockRoleRepo) Update(ctx context.Context, role *domain.Role) error {
	cp := *role
	m.roles[role.ID] = &cp
	return nil
}

func (m *mockRoleRepo) Delete(ctx context.Context, id string) error {
	delete(m.roles, id)
	return nil
}

func (m *mockRoleRepo) AssignRoleToUser(ctx context.Context, ur *domain.UserRole) error {
	m.userRoles[ur.UserID] = ur.RoleID
	return nil
}

func (m *mockRoleRepo) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	delete(m.userRoles, userID)
	return nil
}

func (m *mockRoleRepo) GetUserRoles(ctx context.Context, userID string) ([]domain.Role, error) {
	return []domain.Role{}, nil
}

type mockPermRepo struct {
	perms    []domain.Permission
	assigned map[string][]string
}

func (m *mockPermRepo) List(ctx context.Context) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) GetByRoleID(ctx context.Context, roleID string) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error {
	if m.assigned == nil {
		m.assigned = map[string][]string{}
	}
	m.assigned[roleID] = append(m.assigned[roleID], permissionID)
	return nil
}

func (m *mockPermRepo) ReplaceRolePermissions(ctx context.Context, roleID string, permissions []string) error {
	if m.assigned == nil {
		m.assigned = map[string][]string{}
	}
	m.assigned[roleID] = append([]string(nil), permissions...)
	return nil
}

func TestRoleUsecaseListAndCreate(t *testing.T) {
	rr := &mockRoleRepo{
		roles:     map[string]*domain.Role{},
		userRoles: make(map[string]string),
	}
	pr := &mockPermRepo{
		perms: []domain.Permission{
			{ID: "perm-1", Code: "iam:users:read", Description: "Read users"},
		},
	}
	u := NewRoleUsecase(rr, pr)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:   "usr-admin",
		TenantID: "ten-1",
	})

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

	perms, err := u.ListPermissions(ctx)
	if err != nil || len(perms) != 1 {
		t.Fatalf("expected 1 permission, got %d", len(perms))
	}

	if err := u.AssignRole(ctx, "usr-1", role.ID, ""); err != nil {
		t.Errorf("unexpected assign role error: %v", err)
	}

	if err := u.DeleteRole(ctx, role.ID); err != nil {
		t.Fatalf("unexpected DeleteRole error: %v", err)
	}
	if _, err := u.GetRole(ctx, role.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
