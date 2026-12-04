package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/domain"
)

type mockRoleRepo struct {
	roles     map[string]*domain.Role
	userRoles map[string]string
}

func (m *mockRoleRepo) GetByID(ctx context.Context, id string) (*domain.Role, error) {
	if r, ok := m.roles[id]; ok {
		return r, nil
	}
	return nil, nil
}

func (m *mockRoleRepo) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.Name == name {
			return r, nil
		}
	}
	return nil, nil
}

func (m *mockRoleRepo) List(ctx context.Context, tenantID string) ([]domain.Role, error) {
	var list []domain.Role
	for _, r := range m.roles {
		list = append(list, *r)
	}
	return list, nil
}

func (m *mockRoleRepo) Store(ctx context.Context, role *domain.Role) error {
	m.roles[role.ID] = role
	return nil
}

func (m *mockRoleRepo) Update(ctx context.Context, role *domain.Role) error {
	m.roles[role.ID] = role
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
	perms []domain.Permission
}

func (m *mockPermRepo) List(ctx context.Context) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) GetByRoleID(ctx context.Context, roleID string) ([]domain.Permission, error) {
	return m.perms, nil
}

func (m *mockPermRepo) AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error {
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
	ctx := context.Background()

	role, err := u.CreateRole(ctx, domain.Role{
		Name:        "Auditor",
		DisplayName: "Security Auditor",
		Description: "Audit only role",
	})
	if err != nil || role == nil {
		t.Fatalf("unexpected create role error: %v", err)
	}

	roles, err := u.ListRoles(ctx)
	if err != nil || len(roles) != 1 {
		t.Fatalf("expected 1 role, got %d", len(roles))
	}

	perms, err := u.ListPermissions(ctx)
	if err != nil || len(perms) != 1 {
		t.Fatalf("expected 1 permission, got %d", len(perms))
	}

	if err := u.AssignRole(ctx, "usr-1", "role-1", "admin"); err != nil {
		t.Errorf("unexpected assign role error: %v", err)
	}

	if err := u.RemoveRole(ctx, "usr-1", "role-1", "admin"); err != nil {
		t.Errorf("unexpected remove role error: %v", err)
	}
}
