package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/handlers"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	goredis "github.com/redis/go-redis/v9"
)

type routeKYCRepo struct {
	mu     sync.Mutex
	verifs map[string]*domain.KYCVerification
	docs   map[string][]domain.KYCDocument
}

func (m *routeKYCRepo) GetLatestByTenantUser(_ context.Context, tenantID, userID string) (*domain.KYCVerification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.verifs {
		if v.TenantID == tenantID && v.UserID == userID {
			cp := *v
			cp.Documents = append([]domain.KYCDocument(nil), m.docs[v.ID]...)
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *routeKYCRepo) StoreVerification(_ context.Context, kyc *domain.KYCVerification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *kyc
	m.verifs[kyc.ID] = &cp
	return nil
}
func (m *routeKYCRepo) UpdateVerificationStatusConditional(_ context.Context, tenantID, verifID, expStatus, newStatus, reviewerID, note string, reviewedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifs[verifID]
	if !ok || v.TenantID != tenantID || v.Status != expStatus {
		return false, nil
	}
	v.Status = newStatus
	v.ReviewerID = &reviewerID
	v.ReviewerNote = &note
	t := reviewedAt
	v.ReviewedAt = &t
	return true, nil
}
func (m *routeKYCRepo) StoreDocument(_ context.Context, doc *domain.KYCDocument) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs[doc.VerificationID] = append(m.docs[doc.VerificationID], *doc)
	return nil
}
func (m *routeKYCRepo) ListDocumentsByVerificationID(_ context.Context, verifID string) ([]domain.KYCDocument, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]domain.KYCDocument(nil), m.docs[verifID]...), nil
}
func (m *routeKYCRepo) UpdateUserKYCStatus(_ context.Context, _, _ string) error { return nil }

type routeARRepo struct {
	mu        sync.Mutex
	reqs      map[string]*domain.AccessRequest
	approvals []*domain.AccessRequestApproval
}

func (m *routeARRepo) GetByIDInTenant(_ context.Context, tenantID, id string) (*domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reqs[id]
	if !ok || r.TenantID != tenantID {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}
func (m *routeARRepo) GetByIdempotencyKey(_ context.Context, tenantID, idemKey string) (*domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.reqs {
		if r.TenantID == tenantID && r.IdempotencyKey == idemKey {
			cp := *r
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *routeARRepo) ListInTenant(_ context.Context, tenantID, status, requesterMemID string) ([]domain.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.AccessRequest{}
	for _, r := range m.reqs {
		if r.TenantID == tenantID && (status == "" || r.Status == status) && (requesterMemID == "" || r.RequesterMembershipID == requesterMemID) {
			out = append(out, *r)
		}
	}
	return out, nil
}
func (m *routeARRepo) Store(_ context.Context, req *domain.AccessRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *req
	m.reqs[req.ID] = &cp
	return nil
}
func (m *routeARRepo) FinalizeStatusConditional(_ context.Context, tenantID, id, newStatus, step string, expAt *time.Time, finAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reqs[id]
	if !ok || r.TenantID != tenantID || r.Status != "pending" {
		return false, nil
	}
	r.Status = newStatus
	r.CurrentStep = step
	r.ExpiresAt = expAt
	t := finAt
	r.FinalizedAt = &t
	return true, nil
}
func (m *routeARRepo) AddApproval(_ context.Context, approval *domain.AccessRequestApproval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.approvals = append(m.approvals, approval)
	return nil
}

type routeMemUserStore struct {
	users map[string]*domain.IAMUser
}

func (m *routeMemUserStore) GetByID(_ context.Context, id string) (*domain.IAMUser, error) {
	return m.users[id], nil
}
func (m *routeMemUserStore) GetByIDInTenant(_ context.Context, tid, id string) (*domain.IAMUser, error) {
	u := m.users[id]
	if u != nil && u.TenantID == tid {
		return u, nil
	}
	return nil, nil
}
func (m *routeMemUserStore) GetByEmail(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *routeMemUserStore) GetByEmailBlindIdx(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *routeMemUserStore) GetByPhoneBlindIdx(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *routeMemUserStore) GetByUsername(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *routeMemUserStore) List(_ context.Context, _ domain.UserFilter) ([]domain.IAMUser, int, error) {
	return nil, 0, nil
}
func (m *routeMemUserStore) Store(_ context.Context, _ *domain.IAMUser) error  { return nil }
func (m *routeMemUserStore) Update(_ context.Context, _ *domain.IAMUser) error { return nil }
func (m *routeMemUserStore) Delete(_ context.Context, _ string) error          { return nil }
func (m *routeMemUserStore) UpdateFailedAttempts(_ context.Context, _ string, _ int, _ *time.Time) error {
	return nil
}
func (m *routeMemUserStore) UpdatePassword(_ context.Context, _, _ string, _ *time.Time) error {
	return nil
}
func (m *routeMemUserStore) UpdateContact(_ context.Context, _, _, _, _ string, _ time.Time) error {
	return nil
}
func (m *routeMemUserStore) SetMFAEnabled(_ context.Context, _ string, _ bool) error { return nil }

func TestKYCAndJITRoutesExposedInProductionWithoutLegacyRoutes(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")

	roleRepo := &routeMemRoleRepo{
		roles: map[string]*domain.Role{
			"role-std": {ID: "role-std", TenantID: "ten-1", Name: "audit_reader", Permissions: []string{"audit:log:read"}},
		},
		memberships: map[string]routeMembership{
			"mem-cust":     {id: "mem-cust", tenantID: "ten-1", userID: "usr-cust"},
			"mem-reviewer": {id: "mem-reviewer", tenantID: "ten-1", userID: "usr-rev"},
			"mem-t2":       {id: "mem-t2", tenantID: "ten-2", userID: "usr-t2"},
		},
		userRoles: map[string]string{},
	}
	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-cust": {
				MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:kyc:submit", "ciam:profile:read", "iga:request:create"},
			},
			"ten-1:usr-rev": {
				MembershipID: "mem-reviewer", TenantID: "ten-1", UserID: "usr-rev",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_l1", "iga:request:approve_l1"},
			},
		},
	}
	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	kycUC := usecases.NewKYCUsecaseWithDeps(usecases.KYCUsecaseDeps{
		KYCRepo: &routeKYCRepo{verifs: map[string]*domain.KYCVerification{}, docs: map[string][]domain.KYCDocument{}},
		UserRepo: &routeMemUserStore{users: map[string]*domain.IAMUser{
			"usr-cust": {ID: "usr-cust", TenantID: "ten-1", Name: "Cust", KYCStatus: "Pending"},
			"usr-rev":  {ID: "usr-rev", TenantID: "ten-1", Name: "Rev", KYCStatus: "Verified"},
		}},
		RoleRepo:  roleRepo,
		AuthZRepo: authZRepo,
		AuthZ:     authZEval,
	})
	arUC := usecases.NewAccessRequestUsecaseWithDeps(usecases.AccessRequestUsecaseDeps{
		ARRepo:         &routeARRepo{reqs: map[string]*domain.AccessRequest{}},
		RoleRepo:       roleRepo,
		AuthZRepo:      authZRepo,
		AuthZ:          authZEval,
		EpochPublisher: usecases.NewAuthZEpochPublisher(sessStore, authzCache, nil),
	})

	tokCust := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-cust", "ten-1", false)
	tokRev := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-rev", "ten-1", false)

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AuthV1Handler:       &handlers.AuthV1Handler{},
		UserHandler:         handlers.NewUserHandler(nil),
		AuditHandler:        handlers.NewAuditHandler(nil),
		NotificationHandler: handlers.NewNotificationHandler(nil),
		ReportHandler:       handlers.NewReportHandler(nil),
		KYCHandler:          handlers.NewKYCHandler(kycUC),
		ARHandler:           handlers.NewAccessRequestHandler(arUC),
		EnableLegacyRoutes:  false,
		SessionStore:        sessStore,
		RateLimiter:         sessStore,
		OpaqueMgr:           opaqueMgr,
		AuthZEvaluator:      authZEval,
	})

	// Promoted routes require proper RBAC permissions (customer without governance perms gets 403)
	for _, p := range []string{"/api/v1/users", "/api/v1/audit-logs", "/api/v1/notification-rules", "/api/v1/reports/access-summary"} {
		if st, _ := doRouteReq(t, app, http.MethodGet, p, tokCust, nil); st != http.StatusForbidden {
			t.Fatalf("expected 403 for unauthorized customer on promoted route %s, got %d", p, st)
		}
	}
	if st, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/audit-logs", tokRev, map[string]any{"actor": "x", "action": "y", "severity": "INFO"}); st != http.StatusMethodNotAllowed && st != http.StatusNotFound {
		t.Fatalf("expected 405/404 when calling removed POST /api/v1/audit-logs, got %d", st)
	}

	// KYC metadata submit -> get -> sensitive review via routes
	stSub, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/users/usr-cust/kyc", tokCust, []map[string]any{{
		"docType":    "KTP",
		"fileName":   "ktp.png",
		"mimeType":   "image/png",
		"fileSize":   4096,
		"sha256Hash": strings.Repeat("cd", 32),
	}})
	if stSub != http.StatusOK {
		t.Fatalf("expected 200 on POST /users/:id/kyc, got %d", stSub)
	}
	if stGet, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/users/usr-cust/kyc", tokRev, nil); stGet != http.StatusOK {
		t.Fatalf("expected 200 on GET /users/:id/kyc, got %d", stGet)
	}
	if stDeny, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/users/usr-cust/kyc", tokCust, map[string]any{"status": "Verified"}); stDeny != http.StatusForbidden {
		t.Fatalf("expected 403 when customer calls PATCH /users/:id/kyc, got %d", stDeny)
	}
	if stRev, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/users/usr-cust/kyc", tokRev, map[string]any{"status": "Verified", "note": "ok"}); stRev != http.StatusOK {
		t.Fatalf("expected 200 on reviewer PATCH /users/:id/kyc, got %d", stRev)
	}

	// JIT submit -> list -> approve with Idempotency-Key
	stJIT, bodyJIT := doRouteReq(t, app, http.MethodPost, "/api/v1/access-requests", tokCust, map[string]any{
		"roleId": "role-std", "reason": "Incident triage", "durationHours": 2,
	})
	if stJIT != http.StatusOK {
		t.Fatalf("expected 200 on POST /access-requests, got %d (%v)", stJIT, bodyJIT)
	}
	rawData, _ := json.Marshal(bodyJIT["data"])
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rawData, &created)
	if created.ID == "" {
		t.Fatalf("expected created access request ID")
	}

	reqApp, _ := http.NewRequest(http.MethodPost, "/api/v1/access-requests/"+created.ID+"/approve", strings.NewReader(`{"note":"approved"}`))
	reqApp.Header.Set("Content-Type", "application/json")
	reqApp.Header.Set("Authorization", "Bearer "+tokRev)
	reqApp.Header.Set("Idempotency-Key", "route-idem-1")
	respApp, err := app.Test(reqApp)
	if err != nil {
		t.Fatal(err)
	}
	_ = respApp.Body.Close()
	if respApp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /access-requests/:id/approve with Idempotency-Key, got %d", respApp.StatusCode)
	}
}
