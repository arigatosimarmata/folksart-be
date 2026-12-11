package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/handlers"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	goredis "github.com/redis/go-redis/v9"
)

type routeMembership struct {
	id       string
	tenantID string
	userID   string
}

func TestPromotedRoutesExposedInProductionAndFreeAuditCreateRemoved(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		app := fiber.New()
		RegisterHandlers(app, HandlerContainer{
			EnableLegacyRoutes:  enabled,
			UserHandler:         &handlers.UserHandler{},
			KYCHandler:          &handlers.KYCHandler{},
			ARHandler:           &handlers.AccessRequestHandler{},
			AuditHandler:        &handlers.AuditHandler{},
			ReportHandler:       &handlers.ReportHandler{},
			NotificationHandler: &handlers.NotificationHandler{},
		})
		expected := []struct {
			method string
			path   string
		}{
			{"GET", "/api/v1/users"},
			{"GET", "/api/v1/users/:id"},
			{"POST", "/api/v1/users"},
			{"PATCH", "/api/v1/users/:id"},
			{"DELETE", "/api/v1/users/:id"},
			{"GET", "/api/v1/users/:id/kyc"},
			{"POST", "/api/v1/users/:id/kyc"},
			{"PATCH", "/api/v1/users/:id/kyc"},
			{"POST", "/api/v1/access-requests/:id/approve"},
			{"GET", "/api/v1/audit-logs"},
			{"POST", "/api/v1/audit-logs/sign"},
			{"GET", "/api/v1/notification-rules"},
			{"POST", "/api/v1/notification-rules"},
			{"GET", "/api/v1/notifications"},
			{"PATCH", "/api/v1/notifications/:id/read"},
			{"GET", "/api/v1/reports/access-summary"},
			{"GET", "/api/v1/reports/risk-score-trend"},
		}
		for _, want := range expected {
			found := false
			for _, route := range app.GetRoutes(true) {
				if route.Method == want.method && strings.TrimSuffix(route.Path, "/") == want.path {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("EnableLegacyRoutes=%t: expected route %s %s to be registered", enabled, want.method, want.path)
			}
		}
		for _, route := range app.GetRoutes(true) {
			if route.Method == "POST" && strings.TrimSuffix(route.Path, "/") == "/api/v1/audit-logs" {
				t.Errorf("EnableLegacyRoutes=%t: public free-input POST /api/v1/audit-logs must not be exposed", enabled)
			}
		}
	}
}

type anonymousAuthUsecase struct{ domain.AuthV1Usecase }

func (anonymousAuthUsecase) Register(_ context.Context, input domain.RegisterRequestInput) error {
	if input.Email == "unregistered@example.test" {
		return errors.New("test OTP provider unavailable")
	}
	return nil
}

func (anonymousAuthUsecase) ForgotPassword(_ context.Context, _ string, email, _ string) error {
	if email == "registered@example.test" {
		return errors.New("test OTP provider unavailable")
	}
	return nil
}

func TestAnonymousAuthAcceptanceIsUniform(t *testing.T) {
	const window = 50 * time.Millisecond
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := redis.NewSessionStore(client)
	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AuthV1Handler: handlers.NewAuthV1Handler(anonymousAuthUsecase{}, window, nil),
		RateLimiter:   store,
		SessionStore:  store,
		OpaqueMgr:     security.NewOpaqueTokenManager("v1", "test-pepper", ""),
	})

	post := func(path, email string) []byte {
		t.Helper()
		payload, err := json.Marshal(map[string]string{"email": email})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Device-Id", "device-sec-01")
		start := time.Now()
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusAccepted || time.Since(start) < window {
			t.Fatalf("expected HTTP 202 after the shared response window for %s, got %d (%s)", path, resp.StatusCode, body)
		}
		var envelope map[string]any
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Fatal(err)
		}
		meta, ok := envelope["meta"].(map[string]any)
		if !ok || meta["timestamp"] == nil {
			t.Fatalf("expected standard response metadata for %s", path)
		}
		delete(meta, "timestamp") // Time of response is independent of account state.
		normalized, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return normalized
	}
	for _, path := range []string{"/api/v1/auth/register", "/api/v1/auth/password/forgot"} {
		existing := post(path, "registered@example.test")
		unknown := post(path, "unregistered@example.test")
		if !bytes.Equal(existing, unknown) {
			t.Errorf("account-dependent response on %s", path)
		}
	}
}

type routeMemRoleRepo struct {
	roles       map[string]*domain.Role
	memberships map[string]routeMembership
	userRoles   map[string]string
	assignedBy  map[string]string
}

func (m *routeMemRoleRepo) GetByID(_ context.Context, id string) (*domain.Role, error) {
	if r, ok := m.roles[id]; ok {
		cp := *r
		cp.Permissions = append([]string(nil), r.Permissions...)
		return &cp, nil
	}
	return nil, nil
}

func (m *routeMemRoleRepo) GetByName(_ context.Context, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *routeMemRoleRepo) GetByNameInTenant(_ context.Context, tenantID, name string) (*domain.Role, error) {
	for _, r := range m.roles {
		if r.TenantID == tenantID && r.Name == name {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *routeMemRoleRepo) List(_ context.Context, tenantID string) ([]domain.Role, error) {
	out := make([]domain.Role, 0)
	for _, r := range m.roles {
		if tenantID == "" || r.TenantID == tenantID {
			cp := *r
			cp.Permissions = append([]string(nil), r.Permissions...)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (m *routeMemRoleRepo) Store(_ context.Context, role *domain.Role) error {
	cp := *role
	cp.Permissions = append([]string(nil), role.Permissions...)
	m.roles[role.ID] = &cp
	return nil
}

func (m *routeMemRoleRepo) Update(ctx context.Context, role *domain.Role) error {
	_, _, err := m.UpdateAndBumpTenantEpoch(ctx, role)
	return err
}

func (m *routeMemRoleRepo) UpdateAndBumpTenantEpoch(_ context.Context, role *domain.Role) (int64, int64, error) {
	cp := *role
	if cur, ok := m.roles[role.ID]; ok {
		cp.Permissions = append([]string(nil), cur.Permissions...)
	}
	m.roles[role.ID] = &cp
	return 2, 2, nil
}

func (m *routeMemRoleRepo) Delete(_ context.Context, id string) error {
	delete(m.roles, id)
	return nil
}

func (m *routeMemRoleRepo) DeleteAndBumpTenantEpoch(_ context.Context, _, roleID string) (int64, error) {
	delete(m.roles, roleID)
	return 3, nil
}

func (m *routeMemRoleRepo) ResolveTenantMembership(_ context.Context, tenantID, targetID string) (string, string, error) {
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

func (m *routeMemRoleRepo) AssignRoleToUser(ctx context.Context, ur *domain.UserRole) error {
	_, err := m.AssignRoleAndBumpMemberEpoch(ctx, ur)
	return err
}

func (m *routeMemRoleRepo) AssignRoleAndBumpMemberEpoch(ctx context.Context, ur *domain.UserRole) (int64, error) {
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

func (m *routeMemRoleRepo) RemoveRoleFromUser(_ context.Context, userID, _ string) error {
	delete(m.userRoles, userID)
	return nil
}

func (m *routeMemRoleRepo) RemoveRoleAndBumpMemberEpoch(_ context.Context, _, targetID, _ string) (string, string, int64, error) {
	delete(m.userRoles, targetID)
	return targetID, targetID, 3, nil
}

func (m *routeMemRoleRepo) GetUserRoles(_ context.Context, _ string) ([]domain.Role, error) {
	return nil, nil
}

type routeMemPermRepo struct {
	roleRepo *routeMemRoleRepo
	assigned map[string][]string
}

func (m *routeMemPermRepo) List(_ context.Context) ([]domain.Permission, error) {
	return []domain.Permission{
		{ID: "perm-1", Code: "audit:log:read"},
		{ID: "perm-2", Code: "audit:report:export"},
		{ID: "perm-3", Code: "rbac:role:read"},
		{ID: "perm-4", Code: "rbac:role:manage"},
		{ID: "perm-5", Code: "rbac:role:assign"},
		{ID: "perm-6", Code: "tenant:killswitch:execute"},
	}, nil
}

func (m *routeMemPermRepo) GetByRoleID(_ context.Context, _ string) ([]domain.Permission, error) {
	return nil, nil
}

func (m *routeMemPermRepo) AssignPermissionToRole(_ context.Context, roleID, permID string) error {
	m.assigned[roleID] = append(m.assigned[roleID], permID)
	return nil
}

func (m *routeMemPermRepo) ReplaceRolePermissions(_ context.Context, roleID string, permissions []string) error {
	cp := append([]string(nil), permissions...)
	m.assigned[roleID] = cp
	if m.roleRepo != nil {
		if r, ok := m.roleRepo.roles[roleID]; ok {
			r.Permissions = cp
		}
	}
	return nil
}

type routeMemAuthZRepo struct {
	states map[string]*domain.MemberAuthZState
	err    error
}

func (m *routeMemAuthZRepo) LoadMemberAuthZStatePrimary(_ context.Context, tenantID, userID string) (*domain.MemberAuthZState, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.states[tenantID+":"+userID], nil
}

func (m *routeMemAuthZRepo) LockMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string, _ bool, _ string) (*domain.MemberAuthZState, error) {
	return m.LoadMemberAuthZStatePrimary(ctx, tenantID, userID)
}

func (m *routeMemAuthZRepo) ListAuthZEpochsPrimary(_ context.Context) ([]domain.TenantEpochState, []domain.MemberEpochState, error) {
	if m.err != nil {
		return nil, nil, m.err
	}
	return nil, nil, nil
}

func (m *routeMemAuthZRepo) BumpTenantAuthZVersion(_ context.Context, _ string) (int64, error) {
	return 2, m.err
}

func (m *routeMemAuthZRepo) AssignRole(_ context.Context, _, _, _, _ string, _ *time.Time) error {
	return nil
}

type routeMemPolicyRepo struct {
	policies map[string]*domain.Policy
}

func (m *routeMemPolicyRepo) GetByID(_ context.Context, id string) (*domain.Policy, error) {
	return m.policies[id], nil
}
func (m *routeMemPolicyRepo) List(_ context.Context, tenantID string, _ bool) ([]domain.Policy, error) {
	out := make([]domain.Policy, 0)
	for _, p := range m.policies {
		if p.TenantID == tenantID {
			out = append(out, *p)
		}
	}
	return out, nil
}
func (m *routeMemPolicyRepo) Store(_ context.Context, p *domain.Policy) error {
	m.policies[p.ID] = p
	return nil
}
func (m *routeMemPolicyRepo) Update(_ context.Context, p *domain.Policy) error {
	m.policies[p.ID] = p
	return nil
}
func (m *routeMemPolicyRepo) Delete(_ context.Context, id string) error {
	delete(m.policies, id)
	return nil
}

type routeMemUserRepo struct {
	domain.UserRepository
}

type routeMemClientRepo struct {
	clients map[string]*domain.ServiceClient
}

func (r *routeMemClientRepo) Create(_ context.Context, sc *domain.ServiceClient) error {
	r.clients[sc.ClientID] = sc
	return nil
}
func (r *routeMemClientRepo) GetByClientID(_ context.Context, clientID string) (*domain.ServiceClient, error) {
	return r.clients[clientID], nil
}
func (r *routeMemClientRepo) ListByTenant(_ context.Context, tenantID string) ([]domain.ServiceClient, error) {
	return nil, nil
}
func (r *routeMemClientRepo) RotateSecret(_ context.Context, _, _ string) error { return nil }
func (r *routeMemClientRepo) Revoke(_ context.Context, _ string) error          { return nil }
func (r *routeMemClientRepo) UpdateClient(_ context.Context, _, _ string, _ []string, _ string) error {
	return nil
}
func (r *routeMemClientRepo) Delete(_ context.Context, _ string) error { return nil }

func doRouteReq(t *testing.T, app *fiber.App, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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

func issueRouteTestToken(t *testing.T, opaqueMgr *security.OpaqueTokenManager, sessStore domain.SessionStore, userID, tenantID string, limited bool) string {
	t.Helper()
	var raw, hash string
	var err error
	if limited {
		raw, hash, err = opaqueMgr.GenerateLimitedRevokeToken()
	} else {
		raw, hash, err = opaqueMgr.GenerateAccessToken()
	}
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := sessStore.SaveAccessSession(context.Background(), hash, domain.SessionCacheRecord{
		SessionID:        "sess-" + userID,
		SessionCreatedAt: now,
		UserID:           userID,
		TenantID:         tenantID,
		ActorType:        "workforce",
		IsLimitedRevoke:  limited,
		ExpiresAt:        now.Add(15 * time.Minute),
	}, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRoleRoutesTenantIsolationAndRBAC(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")

	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-admin-1": {
				MembershipID: "m-1", TenantID: "ten-1", UserID: "usr-admin-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames:   []string{"tenant_admin"},
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read", "audit:report:export"},
			},
			"ten-1:usr-reader-1": {
				MembershipID: "m-2", TenantID: "ten-1", UserID: "usr-reader-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames:   []string{"role_viewer"},
				Permissions: []string{"rbac:role:read"},
			},
			"ten-1:usr-manager-1": {
				MembershipID: "m-mgr", TenantID: "ten-1", UserID: "usr-manager-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames:   []string{"role_manager"},
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "audit:log:read"},
			},
			"ten-1:usr-assigner-1": {
				MembershipID: "m-asg", TenantID: "ten-1", UserID: "usr-assigner-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames:   []string{"role_assigner"},
				Permissions: []string{"rbac:role:read", "rbac:role:assign", "audit:log:read"},
			},
			"ten-2:usr-admin-2": {
				MembershipID: "m-3", TenantID: "ten-2", UserID: "usr-admin-2",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				RoleNames:   []string{"tenant_admin"},
				Permissions: []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"},
			},
		},
	}
	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)

	roleRepo := &routeMemRoleRepo{
		roles: map[string]*domain.Role{
			"sys-ten1":  {ID: "sys-ten1", TenantID: "ten-1", Name: "tenant_admin", DisplayName: "Tenant Admin", IsSystem: true},
			"role-ten2": {ID: "role-ten2", TenantID: "ten-2", Name: "ten2_role", DisplayName: "Ten2 Role", IsSystem: false},
		},
		memberships: map[string]routeMembership{
			"mem-ten1-target": {id: "mem-ten1-target", tenantID: "ten-1", userID: "usr-target"},
			"mem-ten1-byid":   {id: "mem-ten1-byid", tenantID: "ten-1", userID: "usr-byid"},
			"mem-ten2-victim": {id: "mem-ten2-victim", tenantID: "ten-2", userID: "usr-victim"},
		},
		userRoles:  map[string]string{},
		assignedBy: map[string]string{},
	}
	permRepo := &routeMemPermRepo{roleRepo: roleRepo, assigned: map[string][]string{}}
	roleUC := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:     roleRepo,
		PermRepo:     permRepo,
		AuthZRepo:    authZRepo,
		SessionStore: sessStore,
		AuthZCache:   authzCache,
	})

	tokAdmin1 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-admin-1", "ten-1", false)
	tokReader1 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-reader-1", "ten-1", false)
	tokManager1 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-manager-1", "ten-1", false)
	tokAssigner1 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-assigner-1", "ten-1", false)
	tokAdmin2 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-admin-2", "ten-2", false)
	tokLimited := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-admin-1", "ten-1", true)

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		RoleHandler:    handlers.NewRoleHandler(roleUC),
		SessionStore:   sessStore,
		OpaqueMgr:      opaqueMgr,
		AuthZEvaluator: authZEval,
	})

	// Unauthenticated & limited tokens fail closed
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/roles", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/roles", tokLimited, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for limited token, got %d", st)
	}

	// Catalog & delegation & platform checks
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokAdmin1, map[string]any{
		"name":        "bad_cat",
		"permissions": []string{"fake:perm:write"},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 unknown catalog permission, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokAdmin1, map[string]any{
		"name":        "plat_role",
		"permissions": []string{"tenant:killswitch:execute"},
	}); st != http.StatusForbidden {
		t.Fatalf("expected 403 platform permission without platform authority, got %d", st)
	}

	// Same-tenant admin creates custom role -> 201
	st, created := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokAdmin1, map[string]any{
		"name":        "compliance_auditor",
		"description": "Same-tenant role",
		"permissions": []string{"audit:log:read"},
	})
	if st != http.StatusCreated {
		t.Fatalf("expected 201 creating role, got %d body=%v", st, created)
	}
	role1ID := created["data"].(map[string]any)["id"].(string)

	// Read / Manage / Assign permission separation
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/usr-target", tokManager1, map[string]any{"roleId": role1ID}); st != http.StatusForbidden {
		t.Fatalf("expected 403 manager without rbac:role:assign cannot assign role, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokAssigner1, map[string]any{"name": "assigner_cannot_create", "permissions": []string{"audit:log:read"}}); st != http.StatusForbidden {
		t.Fatalf("expected 403 assigner without rbac:role:manage cannot create role, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/usr-target", tokAssigner1, map[string]any{"roleId": role1ID}); st != http.StatusOK || roleRepo.assignedBy["usr-target"] != "usr-assigner-1" {
		t.Fatalf("expected 200 assigner can assign role, got %d assignedBy=%v", st, roleRepo.assignedBy)
	}

	// Read-only user in ten-1 can read, cannot mutate
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/roles/"+role1ID, tokReader1, nil); st != http.StatusOK {
		t.Fatalf("expected 200 read-only same-tenant get, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/roles/"+role1ID, tokReader1, map[string]any{"displayName": "No"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 read-only patch, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodDelete, "/api/v1/roles/"+role1ID, tokReader1, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 read-only delete, got %d", st)
	}

	// Cross-tenant admin (ten-2) cannot see or mutate ten-1 roles
	stList2, list2 := doRouteReq(t, app, http.MethodGet, "/api/v1/roles", tokAdmin2, nil)
	if stList2 != http.StatusOK {
		t.Fatalf("expected 200 listing ten-2 roles, got %d", stList2)
	}
	for _, rawItem := range list2["data"].([]any) {
		item := rawItem.(map[string]any)
		if item["id"] == role1ID || item["tenantId"] != "ten-2" {
			t.Fatalf("cross-tenant leak in GET /roles: %+v", item)
		}
	}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/roles/" + role1ID, nil},
		{http.MethodPatch, "/api/v1/roles/" + role1ID, map[string]any{"displayName": "CrossTenantHijack"}},
		{http.MethodDelete, "/api/v1/roles/" + role1ID, nil},
		{http.MethodPost, "/api/v1/roles/assign/usr-2", map[string]any{"roleId": role1ID}},
	} {
		if st, _ := doRouteReq(t, app, tc.method, tc.path, tokAdmin2, tc.body); st != http.StatusNotFound {
			t.Fatalf("expected 404 cross-tenant %s %s, got %d", tc.method, tc.path, st)
		}
	}

	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/usr-victim", tokAdmin1, map[string]any{"roleId": role1ID}); st != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant target user assign, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/mem-ten2-victim", tokAdmin1, map[string]any{"roleId": role1ID}); st != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant target membership assign, got %d", st)
	}
	if _, mutated := roleRepo.userRoles["usr-victim"]; mutated {
		t.Fatalf("cross-tenant target usr-victim was mutated: %v", roleRepo.userRoles)
	}

	// Same-tenant admin happy path: Get, Patch, Assign (with spoofed operator ignored), ListPermissions (no plat perm), Delete
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/roles/"+role1ID, tokAdmin1, nil); st != http.StatusOK {
		t.Fatalf("expected 200 same-tenant get, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/roles/"+role1ID, tokAdmin1, map[string]any{"displayName": "Auditor Updated"}); st != http.StatusOK {
		t.Fatalf("expected 200 same-tenant patch, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/usr-target", tokAdmin1, map[string]any{"roleId": role1ID, "operator": "spoofed-client"}); st != http.StatusOK || roleRepo.userRoles["usr-target"] != role1ID || roleRepo.assignedBy["usr-target"] != "usr-admin-1" {
		t.Fatalf("expected 200 and actor attribution on assign by user_id, got %d userRoles=%v assignedBy=%v", st, roleRepo.userRoles, roleRepo.assignedBy)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles/assign/mem-ten1-byid", tokAdmin1, map[string]any{"roleId": role1ID}); st != http.StatusOK || roleRepo.userRoles["usr-byid"] != role1ID {
		t.Fatalf("expected 200 same-tenant assign by membership_id, got %d userRoles=%v", st, roleRepo.userRoles)
	}
	stPerm, permBody := doRouteReq(t, app, http.MethodGet, "/api/v1/permissions", tokAdmin1, nil)
	if stPerm != http.StatusOK {
		t.Fatalf("expected 200 permissions, got %d", stPerm)
	}
	for _, rawP := range permBody["data"].([]any) {
		p := rawP.(map[string]any)
		if domain.IsPlatformPermission(p["key"].(string)) {
			t.Fatalf("regular tenant admin /permissions leaked platform permission %v", p)
		}
	}
	if st, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/roles/sys-ten1", tokAdmin1, map[string]any{"displayName": "No"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 system role patch, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodDelete, "/api/v1/roles/sys-ten1", tokAdmin1, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 system role delete, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodDelete, "/api/v1/roles/"+role1ID, tokAdmin1, nil); st != http.StatusOK {
		t.Fatalf("expected 200 same-tenant delete, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/roles/"+role1ID, tokAdmin1, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", st)
	}
}

func TestSensitiveRoutesAuthoritativeFailClosed(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")

	// Stale Redis AuthZ cache grants all permissions at v(1,1), while Primary already revoked them at mVer=2
	ctx := context.Background()
	_ = sessStore.SetTenantEpoch(ctx, "ten-1", 1)
	_ = sessStore.SetMemberEpoch(ctx, "ten-1:usr-op", 1)
	_ = authzCache.SetBundle(ctx, "authz:bundle:ten-1:usr-op:1:1", domain.AuthZBundle{
		MembershipID: "m-op", TenantID: "ten-1", UserID: "usr-op",
		MemberVersion: 1, TenantVersion: 1,
		Permissions: []string{"rbac:role:manage", "authz:policy:manage", "iam:service_client:manage"},
	}, 5*time.Minute)

	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-op": {
				MembershipID: "m-op", TenantID: "ten-1", UserID: "usr-op",
				MemberVersion: 2, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{},
			},
		},
	}
	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	roleRepo := &routeMemRoleRepo{roles: map[string]*domain.Role{}, memberships: map[string]routeMembership{}, userRoles: map[string]string{}}
	permRepo := &routeMemPermRepo{roleRepo: roleRepo, assigned: map[string][]string{}}
	roleUC := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{RoleRepo: roleRepo, PermRepo: permRepo, AuthZRepo: authZRepo})
	polUC := usecases.NewPolicyUsecaseWithDeps(&routeMemPolicyRepo{policies: map[string]*domain.Policy{}}, &routeMemUserRepo{}, authZRepo, nil, nil)
	introUC := usecases.NewIntrospectUsecase(sessStore, nil, nil, &routeMemClientRepo{clients: map[string]*domain.ServiceClient{}}, opaqueMgr, nil, authZEval, nil).WithAuthoritativeGuard(authZRepo, nil)

	tokOp := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-op", "ten-1", false)
	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AuthV1Handler:     &handlers.AuthV1Handler{},
		IntrospectHandler: handlers.NewIntrospectHandler(introUC),
		RoleHandler:       handlers.NewRoleHandler(roleUC),
		PolicyHandler:     handlers.NewPolicyHandler(polUC),
		SessionStore:      sessStore,
		OpaqueMgr:         opaqueMgr,
		AuthZEvaluator:    authZEval,
	})

	// 1. Stale cache must NOT allow revoked actor on RBAC, Policy, or ServiceClient mutations
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokOp, map[string]any{"name": "stale_bypass"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /roles with revoked Primary perm despite stale cache, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/policies", tokOp, map[string]any{"name": "p1", "resourcePattern": "r", "actionPattern": "a"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /policies with revoked Primary perm despite stale cache, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/internal/service-clients", tokOp, map[string]any{"name": "gw"}); st != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /internal/service-clients with revoked Primary perm despite stale cache, got %d", st)
	}

	// 2. Primary outage must fail closed (503) across all 3 sensitive mutation surfaces
	authZRepo.err = errors.New("primary db down")
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokOp, map[string]any{"name": "outage"}); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed on POST /roles, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/policies", tokOp, map[string]any{"name": "outage", "resourcePattern": "r", "actionPattern": "a"}); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed on POST /policies, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/internal/service-clients", tokOp, map[string]any{"name": "outage"}); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed on POST /internal/service-clients, got %d", st)
	}
}

func TestSensitiveRoutesRedisFailureFailClosed(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")

	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-op": {
				MembershipID: "m-op", TenantID: "ten-1", UserID: "usr-op",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"rbac:role:manage", "rbac:role:read"},
			},
		},
	}
	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	roleRepo := &routeMemRoleRepo{roles: map[string]*domain.Role{}, memberships: map[string]routeMembership{}, userRoles: map[string]string{}}
	permRepo := &routeMemPermRepo{
		roleRepo: roleRepo,
		assigned: map[string][]string{},
	}
	roleUC := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{RoleRepo: roleRepo, PermRepo: permRepo, AuthZRepo: authZRepo})
	tokOp := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-op", "ten-1", false)

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AuthV1Handler:  &handlers.AuthV1Handler{},
		RoleHandler:    handlers.NewRoleHandler(roleUC),
		SessionStore:   sessStore,
		OpaqueMgr:      opaqueMgr,
		AuthZEvaluator: authZEval,
	})

	// 1. Redis AuthZ Cache outage on sensitive route falls back cleanly to MySQL Primary
	mrAuthZ.Close()
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokOp, map[string]any{
		"name": "primary_fallback_ok", "permissions": []string{"rbac:role:read"},
	}); st != http.StatusCreated {
		t.Fatalf("expected 201 via MySQL Primary authoritative path during Redis AuthZ outage, got %d", st)
	}

	// Revoke on Primary while AuthZ cache is down -> must deny 403
	authZRepo.states["ten-1:usr-op"].Permissions = []string{}
	authZRepo.states["ten-1:usr-op"].MemberVersion = 2
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokOp, map[string]any{
		"name": "revoked_denied", "permissions": []string{"rbac:role:read"},
	}); st != http.StatusForbidden {
		t.Fatalf("expected 403 after Primary revocation during Redis AuthZ outage, got %d", st)
	}

	// 2. Redis Session Store failure during sensitive access -> must fail closed 503
	mrSess.Close()
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/roles", tokOp, map[string]any{
		"name": "redis_sess_down",
	}); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when Redis Session Store fails, got %d", st)
	}
}
