package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type stubMembership struct {
	id       string
	tenantID string
	userID   string
}

type stubRoleRepo struct {
	roles       map[string]*domain.Role
	memberships map[string]stubMembership
	userRoles   map[string]string
	assignedBy  map[string]string
}

func (m *stubRoleRepo) GetByID(_ context.Context, id string) (*domain.Role, error) {
	if r, ok := m.roles[id]; ok {
		cp := *r
		cp.Permissions = append([]string(nil), r.Permissions...)
		return &cp, nil
	}
	return nil, nil
}

func (m *stubRoleRepo) GetByName(_ context.Context, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *stubRoleRepo) GetByNameInTenant(_ context.Context, tenantID, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.TenantID == tenantID && r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *stubRoleRepo) List(_ context.Context, tenantID string) ([]domain.Role, error) {
	out := make([]domain.Role, 0)
	for _, r := range m.roles {
		if tenantID == "" || r.TenantID == tenantID {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (m *stubRoleRepo) Store(_ context.Context, role *domain.Role) error {
	cp := *role
	cp.Permissions = append([]string(nil), role.Permissions...)
	m.roles[role.ID] = &cp
	return nil
}

func (m *stubRoleRepo) Update(ctx context.Context, role *domain.Role) error {
	_, _, err := m.UpdateAndBumpTenantEpoch(ctx, role)
	return err
}

func (m *stubRoleRepo) UpdateAndBumpTenantEpoch(_ context.Context, role *domain.Role) (int64, int64, error) {
	cp := *role
	if cur, ok := m.roles[role.ID]; ok {
		cp.Permissions = append([]string(nil), cur.Permissions...)
	}
	m.roles[role.ID] = &cp
	return 2, 2, nil
}

func (m *stubRoleRepo) Delete(_ context.Context, id string) error {
	delete(m.roles, id)
	return nil
}

func (m *stubRoleRepo) DeleteAndBumpTenantEpoch(_ context.Context, _, roleID string) (int64, error) {
	delete(m.roles, roleID)
	return 3, nil
}

func (m *stubRoleRepo) ResolveTenantMembership(_ context.Context, tenantID, targetID string) (string, string, error) {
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

func (m *stubRoleRepo) AssignRoleToUser(ctx context.Context, ur *domain.UserRole) error {
	_, err := m.AssignRoleAndBumpMemberEpoch(ctx, ur)
	return err
}

func (m *stubRoleRepo) AssignRoleAndBumpMemberEpoch(ctx context.Context, ur *domain.UserRole) (int64, error) {
	r, ok := m.roles[ur.RoleID]
	if !ok || r.TenantID != ur.TenantID {
		return 0, errs.ErrNotFound
	}
	target := ur.MembershipID
	if target == "" {
		target = ur.UserID
	}
	_, uid, err := m.ResolveTenantMembership(ctx, ur.TenantID, target)
	if err != nil {
		return 0, err
	}
	m.userRoles[uid] = ur.RoleID
	if m.assignedBy == nil {
		m.assignedBy = map[string]string{}
	}
	m.assignedBy[uid] = ur.AssignedBy
	return 2, nil
}

func (m *stubRoleRepo) RemoveRoleFromUser(_ context.Context, userID, _ string) error {
	delete(m.userRoles, userID)
	return nil
}

func (m *stubRoleRepo) RemoveRoleAndBumpMemberEpoch(_ context.Context, _, targetID, _ string) (string, string, int64, error) {
	delete(m.userRoles, targetID)
	return targetID, targetID, 3, nil
}

func (m *stubRoleRepo) GetUserRoles(_ context.Context, _ string) ([]domain.Role, error) {
	return nil, nil
}

type stubPermRepo struct {
	roleRepo *stubRoleRepo
	assigned map[string][]string
}

func (m *stubPermRepo) List(_ context.Context) ([]domain.Permission, error) {
	return []domain.Permission{
		{ID: "perm-1", Code: "audit:log:read"},
		{ID: "perm-2", Code: "audit:report:export"},
		{ID: "perm-3", Code: "rbac:role:read"},
		{ID: "perm-4", Code: "rbac:role:manage"},
		{ID: "perm-5", Code: "rbac:role:assign"},
		{ID: "perm-6", Code: "tenant:killswitch:execute"},
	}, nil
}

func (m *stubPermRepo) GetByRoleID(_ context.Context, _ string) ([]domain.Permission, error) {
	return nil, nil
}

func (m *stubPermRepo) AssignPermissionToRole(_ context.Context, roleID, permID string) error {
	m.assigned[roleID] = append(m.assigned[roleID], permID)
	return nil
}

func (m *stubPermRepo) ReplaceRolePermissions(_ context.Context, roleID string, permissions []string) error {
	cp := append([]string(nil), permissions...)
	m.assigned[roleID] = cp
	if m.roleRepo != nil {
		if r, ok := m.roleRepo.roles[roleID]; ok {
			r.Permissions = cp
		}
	}
	return nil
}

type stubAuthZRepo struct {
	states map[string]*domain.MemberAuthZState
}

func (m *stubAuthZRepo) LoadMemberAuthZStatePrimary(_ context.Context, tid, uid string) (*domain.MemberAuthZState, error) {
	return m.states[tid+":"+uid], nil
}

func (m *stubAuthZRepo) LockMemberAuthZStatePrimary(_ context.Context, tid, uid string, _ bool, _ string) (*domain.MemberAuthZState, error) {
	return m.states[tid+":"+uid], nil
}

func (m *stubAuthZRepo) ListAuthZEpochsPrimary(_ context.Context) ([]domain.TenantEpochState, []domain.MemberEpochState, error) {
	return nil, nil, nil
}

func (m *stubAuthZRepo) BumpTenantAuthZVersion(_ context.Context, _ string) (int64, error) {
	return 2, nil
}

func (m *stubAuthZRepo) AssignRole(_ context.Context, _, _, _, _ string, _ *time.Time) error {
	return nil
}

func doRoleHTTP(t *testing.T, app *fiber.App, method, path, tenantID string, payload any) (int, map[string]any) {
	t.Helper()
	var bodyReader *bytes.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		bodyReader = bytes.NewReader(b)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Test-Tenant", tenantID)
	}
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var decoded map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp.StatusCode, decoded
}

func TestRoleHandlerCRUDLifecycle(t *testing.T) {
	rr := &stubRoleRepo{
		roles: map[string]*domain.Role{
			"sys-role-1": {ID: "sys-role-1", TenantID: "ten-1", Name: "tenant_admin", DisplayName: "Tenant Admin", IsSystem: true},
		},
		memberships: map[string]stubMembership{
			"mem-ten1-2": {id: "mem-ten1-2", tenantID: "ten-1", userID: "usr-2"},
			"mem-ten1-3": {id: "mem-ten1-3", tenantID: "ten-1", userID: "usr-3"},
			"mem-ten2-9": {id: "mem-ten2-9", tenantID: "ten-2", userID: "usr-9"},
		},
		userRoles:  map[string]string{},
		assignedBy: map[string]string{},
	}
	pr := &stubPermRepo{roleRepo: rr, assigned: map[string][]string{}}
	az := &stubAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-admin": {
				MembershipID: "mem-admin-1", TenantID: "ten-1", UserID: "usr-admin",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read", "audit:report:export"},
			},
			"ten-2:usr-admin": {
				MembershipID: "mem-admin-2", TenantID: "ten-2", UserID: "usr-admin",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"},
			},
		},
	}
	ru := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:  rr,
		PermRepo:  pr,
		AuthZRepo: az,
	})
	h := NewRoleHandler(ru)

	app := fiber.New(fiber.Config{Immutable: true})
	app.Use(func(c *fiber.Ctx) error {
		tid := c.Get("X-Test-Tenant")
		if tid == "" {
			tid = "ten-1"
		}
		c.SetUserContext(ctxutil.WithActor(c.UserContext(), ctxutil.ActorContext{
			UserID:   "usr-admin",
			TenantID: tid,
		}))
		return c.Next()
	})
	roles := app.Group("/api/v1/roles")
	roles.Get("/", h.ListRoles)
	roles.Get("/:id", h.GetRole)
	roles.Post("/", h.CreateRole)
	roles.Patch("/:id", h.UpdateRole)
	roles.Delete("/:id", h.DeleteRole)
	roles.Post("/assign/:id", h.AssignUserRole)

	// 1. Catalog & delegation validation on create; omitted displayName defaults cleanly
	if code, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles", "ten-1", map[string]any{
		"name":        "invalid_perm_role",
		"permissions": []string{"nonexistent:perm:read"},
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown permission, got %d", code)
	}
	if code, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles", "ten-1", map[string]any{
		"name":        "platform_perm_role",
		"permissions": []string{"tenant:killswitch:execute"},
	}); code != http.StatusForbidden {
		t.Fatalf("expected 403 on delegating platform permission, got %d", code)
	}

	code, created := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles", "ten-1", map[string]any{
		"name":        "compliance_auditor",
		"description": "Auditor role",
		"permissions": []string{"audit:log:read"},
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 on create role, got %d body=%v", code, created)
	}
	roleData := created["data"].(map[string]any)
	roleID := roleData["id"].(string)
	if roleData["displayName"] != "compliance_auditor" {
		t.Fatalf("expected displayName default to name, got %v", roleData["displayName"])
	}

	// 2. List roles returns 200
	if st, _ := doRoleHTTP(t, app, http.MethodGet, "/api/v1/roles", "ten-1", nil); st != http.StatusOK {
		t.Fatalf("expected 200 on list roles, got %d", st)
	}

	// 3. Get own role -> 200; cross-tenant Get -> 404
	if st, _ := doRoleHTTP(t, app, http.MethodGet, "/api/v1/roles/"+roleID, "ten-1", nil); st != http.StatusOK {
		t.Fatalf("expected 200 on get own role, got %d", st)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodGet, "/api/v1/roles/"+roleID, "ten-2", nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant get role, got %d", st)
	}

	// 4. Patch role updates fields & permissions -> 200
	stPatch, patched := doRoleHTTP(t, app, http.MethodPatch, "/api/v1/roles/"+roleID, "ten-1", map[string]any{
		"displayName": "Lead Compliance Auditor",
		"description": "Updated desc",
		"permissions": []string{"audit:log:read", "audit:report:export"},
	})
	if stPatch != http.StatusOK || patched["data"].(map[string]any)["displayName"] != "Lead Compliance Auditor" || len(pr.assigned[roleID]) != 2 {
		t.Fatalf("unexpected patch result code=%d body=%v perms=%v", stPatch, patched, pr.assigned[roleID])
	}

	// 5. Assign role in same tenant (by user_id + ignored operator and by membership_id) -> 200; cross-tenant targets -> 404 without mutation
	if st, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles/assign/usr-2", "ten-1", map[string]any{
		"roleId":   roleID,
		"operator": "spoofed-client-operator",
	}); st != http.StatusOK || rr.userRoles["usr-2"] != roleID || rr.assignedBy["usr-2"] != "usr-admin" {
		t.Fatalf("expected 200 and actor attribution on assign role, got %d userRoles=%v assignedBy=%v", st, rr.userRoles, rr.assignedBy)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles/assign/mem-ten1-3", "ten-1", map[string]any{
		"roleId": roleID,
	}); st != http.StatusOK || rr.userRoles["usr-3"] != roleID {
		t.Fatalf("expected 200 on assign role by membership_id, got %d userRoles=%v", st, rr.userRoles)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles/assign/usr-9", "ten-1", map[string]any{
		"roleId": roleID,
	}); st != http.StatusNotFound {
		t.Fatalf("expected 404 assigning ten-1 role to ten-2 user_id, got %d", st)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles/assign/mem-ten2-9", "ten-1", map[string]any{
		"roleId": roleID,
	}); st != http.StatusNotFound {
		t.Fatalf("expected 404 assigning ten-1 role to ten-2 membership_id, got %d", st)
	}
	if _, mutated := rr.userRoles["usr-9"]; mutated {
		t.Fatalf("cross-tenant target usr-9 was mutated: %v", rr.userRoles)
	}

	// 6. System role PATCH & DELETE blocked with 403
	if st, _ := doRoleHTTP(t, app, http.MethodPatch, "/api/v1/roles/sys-role-1", "ten-1", map[string]any{"displayName": "Override"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 updating system role, got %d", st)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodDelete, "/api/v1/roles/sys-role-1", "ten-1", nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 deleting system role, got %d", st)
	}

	// 7. Delete custom role -> 200, then Get -> 404
	if st, _ := doRoleHTTP(t, app, http.MethodDelete, "/api/v1/roles/"+roleID, "ten-1", nil); st != http.StatusOK {
		t.Fatalf("expected 200 deleting role, got %d", st)
	}
	if st, _ := doRoleHTTP(t, app, http.MethodGet, "/api/v1/roles/"+roleID, "ten-1", nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting role, got %d", st)
	}
}
