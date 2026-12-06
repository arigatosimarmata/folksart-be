package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type stubRoleRepo struct {
	roles     map[string]*domain.Role
	userRoles map[string]string
}

func (m *stubRoleRepo) GetByID(_ context.Context, id string) (*domain.Role, error) {
	if r, ok := m.roles[id]; ok {
		cp := *r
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
	m.roles[role.ID] = &cp
	return nil
}

func (m *stubRoleRepo) Update(_ context.Context, role *domain.Role) error {
	cp := *role
	m.roles[role.ID] = &cp
	return nil
}

func (m *stubRoleRepo) Delete(_ context.Context, id string) error {
	delete(m.roles, id)
	return nil
}

func (m *stubRoleRepo) AssignRoleToUser(_ context.Context, ur *domain.UserRole) error {
	m.userRoles[ur.UserID] = ur.RoleID
	return nil
}

func (m *stubRoleRepo) RemoveRoleFromUser(_ context.Context, userID, _ string) error {
	delete(m.userRoles, userID)
	return nil
}

func (m *stubRoleRepo) GetUserRoles(_ context.Context, _ string) ([]domain.Role, error) {
	return nil, nil
}

type stubPermRepo struct {
	assigned map[string][]string
}

func (m *stubPermRepo) List(_ context.Context) ([]domain.Permission, error) {
	return []domain.Permission{{ID: "perm-1", Code: "audit:log:read"}}, nil
}

func (m *stubPermRepo) GetByRoleID(_ context.Context, _ string) ([]domain.Permission, error) {
	return nil, nil
}

func (m *stubPermRepo) AssignPermissionToRole(_ context.Context, roleID, permID string) error {
	m.assigned[roleID] = append(m.assigned[roleID], permID)
	return nil
}

func (m *stubPermRepo) ReplaceRolePermissions(_ context.Context, roleID string, permissions []string) error {
	m.assigned[roleID] = append([]string(nil), permissions...)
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
		userRoles: map[string]string{},
	}
	pr := &stubPermRepo{assigned: map[string][]string{}}
	ru := usecases.NewRoleUsecase(rr, pr)
	h := NewRoleHandler(ru)

	app := fiber.New()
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

	// 1. Create with omitted displayName defaults cleanly and returns 201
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

	// 5. Assign role -> 200
	if st, _ := doRoleHTTP(t, app, http.MethodPost, "/api/v1/roles/assign/usr-2", "ten-1", map[string]any{
		"roleId": roleID,
	}); st != http.StatusOK || rr.userRoles["usr-2"] != roleID {
		t.Fatalf("expected 200 on assign role, got %d userRoles=%v", st, rr.userRoles)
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
