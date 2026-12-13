package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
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

type govMemUserRepo struct {
	mu    sync.Mutex
	users map[string]*domain.IAMUser
}

func (m *govMemUserRepo) GetByID(_ context.Context, id string) (*domain.IAMUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		cp := *u
		return &cp, nil
	}
	return nil, nil
}
func (m *govMemUserRepo) GetByIDInTenant(_ context.Context, tid, id string) (*domain.IAMUser, error) {
	u, _ := m.GetByID(context.Background(), id)
	if u != nil && u.TenantID == tid {
		return u, nil
	}
	return nil, nil
}
func (m *govMemUserRepo) GetByEmail(_ context.Context, email string) (*domain.IAMUser, error) {
	return m.GetByEmailBlindIdx(context.Background(), email)
}
func (m *govMemUserRepo) GetByEmailBlindIdx(_ context.Context, idx string) (*domain.IAMUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.EmailBlindIdx == idx || u.Email == idx {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *govMemUserRepo) GetByPhoneBlindIdx(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *govMemUserRepo) GetByUsername(_ context.Context, _ string) (*domain.IAMUser, error) {
	return nil, nil
}
func (m *govMemUserRepo) List(_ context.Context, f domain.UserFilter) ([]domain.IAMUser, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.IAMUser, 0)
	for _, u := range m.users {
		if f.TenantID != "" && u.TenantID != f.TenantID {
			continue
		}
		out = append(out, *u)
	}
	return out, len(out), nil
}
func (m *govMemUserRepo) Store(_ context.Context, u *domain.IAMUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *u
	m.users[u.ID] = &cp
	return nil
}
func (m *govMemUserRepo) Update(_ context.Context, u *domain.IAMUser) error {
	return m.Store(context.Background(), u)
}
func (m *govMemUserRepo) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, id)
	return nil
}
func (m *govMemUserRepo) UpdateFailedAttempts(_ context.Context, _ string, _ int, _ *time.Time) error {
	return nil
}
func (m *govMemUserRepo) UpdatePassword(_ context.Context, _, _ string, _ *time.Time) error {
	return nil
}
func (m *govMemUserRepo) UpdateContact(_ context.Context, _, _, _, _ string, _ time.Time) error {
	return nil
}
func (m *govMemUserRepo) SetMFAEnabled(_ context.Context, _ string, _ bool) error { return nil }

type govMemAuditRepo struct {
	mu   sync.Mutex
	logs []domain.AuditLog
}

func (m *govMemAuditRepo) Store(_ context.Context, l *domain.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.CurrentHash == "" {
		l.CurrentHash = domain.ComputeAuditRecordHash(l)
	}
	m.logs = append(m.logs, *l)
	return nil
}
func (m *govMemAuditRepo) List(_ context.Context, f domain.AuditFilter) ([]domain.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.AuditLog, 0)
	for _, l := range m.logs {
		if f.TenantID != "" && l.TenantID != f.TenantID {
			continue
		}
		out = append(out, l)
	}
	return out, nil
}
func (m *govMemAuditRepo) GetLatestLog(_ context.Context) (*domain.AuditLog, error) {
	return m.GetLatestLogInTenant(context.Background(), "")
}
func (m *govMemAuditRepo) GetLatestLogInTenant(_ context.Context, tid string) (*domain.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.logs) - 1; i >= 0; i-- {
		if tid == "" || m.logs[i].TenantID == tid {
			cp := m.logs[i]
			return &cp, nil
		}
	}
	return nil, nil
}

type govMemNotifRepo struct {
	mu     sync.Mutex
	rules  []domain.NotificationRule
	notifs []domain.Notification
}

func (m *govMemNotifRepo) ListRules(_ context.Context, tid string) ([]domain.NotificationRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.NotificationRule
	for _, r := range m.rules {
		if r.TenantID == tid {
			out = append(out, r)
		}
	}
	return out, nil
}
func (m *govMemNotifRepo) StoreRule(_ context.Context, rule *domain.NotificationRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rules {
		if r.TenantID == rule.TenantID && r.EventName == rule.EventName {
			return errs.ErrConflict
		}
	}
	m.rules = append(m.rules, *rule)
	return nil
}
func (m *govMemNotifRepo) ListNotificationsByUserID(_ context.Context, tid, uid string) ([]domain.Notification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.Notification
	for _, n := range m.notifs {
		if n.TenantID == tid && n.UserID == uid {
			out = append(out, n)
		}
	}
	return out, nil
}
func (m *govMemNotifRepo) StoreNotification(_ context.Context, n *domain.Notification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.notifs = append(m.notifs, *n)
	return nil
}
func (m *govMemNotifRepo) MarkAsRead(_ context.Context, tid, uid, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.notifs {
		if m.notifs[i].ID == id && m.notifs[i].TenantID == tid && m.notifs[i].UserID == uid {
			now := time.Now().UTC()
			m.notifs[i].ReadAt = &now
			m.notifs[i].Status = "READ"
			return nil
		}
	}
	return errs.ErrNotFound
}

type govMemTenantRepo struct {
	roleRepo *routeMemRoleRepo
}

func (g *govMemTenantRepo) CreateTenant(_ context.Context, _ *domain.Tenant) error { return nil }
func (g *govMemTenantRepo) GetTenantByID(_ context.Context, _ string) (*domain.Tenant, error) {
	return nil, nil
}
func (g *govMemTenantRepo) GetTenantBySlug(_ context.Context, _ string) (*domain.Tenant, error) {
	return nil, nil
}
func (g *govMemTenantRepo) UpdateSecurityPolicy(_ context.Context, _, _ string) (int64, error) {
	return 1, nil
}
func (g *govMemTenantRepo) UpdateTenantStatus(_ context.Context, _, _ string) (int64, error) {
	return 1, nil
}
func (g *govMemTenantRepo) UpdateTenantProfile(_ context.Context, _, _, _ string) error { return nil }
func (g *govMemTenantRepo) ListTenants(_ context.Context, _ bool) ([]domain.Tenant, error) {
	return nil, nil
}
func (g *govMemTenantRepo) GetIDPConfig(_ context.Context, _, _ string) (*domain.TenantIDPConfig, error) {
	return nil, nil
}
func (g *govMemTenantRepo) UpsertIDPConfig(_ context.Context, _ *domain.TenantIDPConfig) error {
	return nil
}
func (g *govMemTenantRepo) CreateMembership(_ context.Context, m *domain.TenantMembership) error {
	g.roleRepo.memberships[m.ID] = routeMembership{id: m.ID, tenantID: m.TenantID, userID: m.UserID}
	return nil
}
func (g *govMemTenantRepo) GetMembership(_ context.Context, tid, uid string) (*domain.TenantMembership, error) {
	for _, m := range g.roleRepo.memberships {
		if m.tenantID == tid && m.userID == uid {
			return &domain.TenantMembership{ID: m.id, TenantID: tid, UserID: uid, Status: "active"}, nil
		}
	}
	return nil, nil
}
func (g *govMemTenantRepo) BumpMembershipAuthZVersion(_ context.Context, _ string) (int64, error) {
	return 2, nil
}
func (g *govMemTenantRepo) UpdateMembershipStatusAndBumpEpoch(_ context.Context, _, _, _ string) (int64, error) {
	return 2, nil
}

type govMemReportRepo struct{}

func (m *govMemReportRepo) GetAccessSummary(_ context.Context, _ string) (*domain.AccessSummary, error) {
	return &domain.AccessSummary{TotalUsers: 2, ActiveUsers: 2, RoleDistribution: map[string]int{"tenant_admin": 1}}, nil
}
func (m *govMemReportRepo) GetRiskTrends(_ context.Context, _ string) ([]domain.RiskTrendItem, error) {
	return []domain.RiskTrendItem{{Date: "2026-12-09", AverageRisk: 15, CriticalLogs: 0, HighRiskUsers: 0}}, nil
}

func TestPromotedGovernanceRoutesEndToEnd(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	kms, _ := security.NewLocalKMS("test-kms-master-secret")

	roleRepo := &routeMemRoleRepo{
		roles: map[string]*domain.Role{
			"role-analyst": {ID: "role-analyst", TenantID: "ten-1", Name: "analyst", Permissions: []string{"audit:log:read"}},
		},
		memberships: map[string]routeMembership{
			"mem-admin": {id: "mem-admin", tenantID: "ten-1", userID: "usr-admin"},
			"mem-t2":    {id: "mem-t2", tenantID: "ten-2", userID: "usr-t2"},
		},
		userRoles: map[string]string{},
	}
	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-admin": {
				MembershipID: "mem-admin", TenantID: "ten-1", UserID: "usr-admin",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{
					"iam:member:read", "iam:member:manage", "rbac:role:assign",
					"audit:log:read", "audit:report:export", "tenant:policy:manage",
				},
			},
			"ten-1:usr-cust": {
				MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:profile:read"},
			},
			"ten-2:usr-t2": {
				MembershipID: "mem-t2", TenantID: "ten-2", UserID: "usr-t2",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iam:member:read", "iam:member:manage", "audit:log:read"},
			},
		},
	}

	userRepo := &govMemUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-t2": {ID: "usr-t2", TenantID: "ten-2", DefaultTenantID: "ten-2", Name: "Tenant2 User", Email: "t2@example.test", Status: "Active"},
		},
	}
	auditRepo := &govMemAuditRepo{}
	notifRepo := &govMemNotifRepo{
		notifs: []domain.Notification{
			{ID: "notif-own", TenantID: "ten-1", UserID: "usr-admin", Title: "MFA Enabled", Message: "ok", Channel: "IN_APP", Status: "SENT", CreatedAt: time.Now().UTC()},
			{ID: "notif-other", TenantID: "ten-1", UserID: "usr-cust", Title: "Other", Message: "no", Channel: "IN_APP", Status: "SENT", CreatedAt: time.Now().UTC()},
		},
	}

	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	userUC := usecases.NewUserUsecaseWithDeps(usecases.UserUsecaseDeps{
		UserRepo:     userRepo,
		TenantRepo:   &govMemTenantRepo{roleRepo: roleRepo},
		RoleRepo:     roleRepo,
		AuthZRepo:    authZRepo,
		AuditRepo:    auditRepo,
		SessionStore: sessStore,
		EpochPub:     usecases.NewAuthZEpochPublisher(sessStore, authzCache, nil),
		KMS:          kms,
		BlindIdxKey:  []byte("test-blind-key"),
	})
	auditUC := usecases.NewAuditUsecase(auditRepo)
	notifUC := usecases.NewNotificationUsecaseWithDeps(notifRepo, authZRepo, nil)
	reportUC := usecases.NewReportUsecase(&govMemReportRepo{})

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AuthV1Handler:       &handlers.AuthV1Handler{},
		UserHandler:         handlers.NewUserHandler(userUC),
		AuditHandler:        handlers.NewAuditHandler(auditUC),
		NotificationHandler: handlers.NewNotificationHandler(notifUC),
		ReportHandler:       handlers.NewReportHandler(reportUC),
		EnableLegacyRoutes:  false, // Production mode: promoted routes MUST stay active
		SessionStore:        sessStore,
		OpaqueMgr:           opaqueMgr,
		AuthZEvaluator:      authZEval,
	})

	tokAdmin := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-admin", "ten-1", false)
	tokCust := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-cust", "ten-1", false)
	tokT2 := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-t2", "ten-2", false)

	// 1. Unauthenticated rejected (401)
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/users", "", nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated GET /users, got %d", st)
	}

	// 2. Customer denied on governance routes (403)
	for _, p := range []string{"/api/v1/users", "/api/v1/audit-logs", "/api/v1/notification-rules", "/api/v1/reports/access-summary", "/api/v1/reports/risk-score-trend"} {
		if st, _ := doRouteReq(t, app, http.MethodGet, p, tokCust, nil); st != http.StatusForbidden {
			t.Fatalf("expected 403 for customer on %s, got %d", p, st)
		}
	}

	// 3. Enroll user -> Get user -> Patch KYC blocked -> Patch Risk -> List Audit & Verify -> Delete
	stEnr, bodyEnr := doRouteReq(t, app, http.MethodPost, "/api/v1/users", tokAdmin, map[string]any{
		"name": "Alice Analyst", "email": "alice@folksart.test", "role": "analyst", "department": "Security",
	})
	if stEnr != http.StatusCreated {
		t.Fatalf("expected 201 on POST /users, got %d (%v)", stEnr, bodyEnr)
	}
	rawUser, _ := json.Marshal(bodyEnr["data"])
	var enrolled struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	}
	_ = json.Unmarshal(rawUser, &enrolled)
	if enrolled.ID == "" || enrolled.Role != "analyst" {
		t.Fatalf("expected created user with delegated role analyst, got %+v", enrolled)
	}

	if stGet, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/users/"+enrolled.ID, tokAdmin, nil); stGet != http.StatusOK {
		t.Fatalf("expected 200 GET /users/:id, got %d", stGet)
	}
	if stCross, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/users/"+enrolled.ID, tokT2, nil); stCross != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET /users/:id, got %d", stCross)
	}

	// KYC override blocked via PATCH /users/:id
	if stKYC, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/users/"+enrolled.ID, tokAdmin, map[string]any{"kycStatus": "Verified"}); stKYC != http.StatusForbidden {
		t.Fatalf("expected 403 blocking kycStatus patch via /users/:id, got %d", stKYC)
	}

	// Free POST /audit-logs must not be exposed
	if stFree, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/audit-logs", tokAdmin, map[string]any{"action": "spoof"}); stFree != http.StatusMethodNotAllowed && stFree != http.StatusNotFound {
		t.Fatalf("expected 405/404 for removed POST /audit-logs, got %d", stFree)
	}

	// Audit list & sign return enrolled log
	stAudit, bodyAudit := doRouteReq(t, app, http.MethodGet, "/api/v1/audit-logs", tokAdmin, nil)
	if stAudit != http.StatusOK {
		t.Fatalf("expected 200 GET /audit-logs, got %d (%v)", stAudit, bodyAudit)
	}
	if stSign, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/audit-logs/sign", tokAdmin, nil); stSign != http.StatusOK {
		t.Fatalf("expected 200 POST /audit-logs/sign, got %d", stSign)
	}

	// Notifications: create rule, list self, mark own read (200), other's (404)
	if stRule, _ := doRouteReq(t, app, http.MethodPost, "/api/v1/notification-rules", tokAdmin, map[string]any{
		"name": "member.enrolled", "trigger": "member.enrolled", "severity": "High", "channels": []string{"EMAIL"},
	}); stRule != http.StatusCreated {
		t.Fatalf("expected 201 POST /notification-rules, got %d", stRule)
	}
	stNotif, bodyNotif := doRouteReq(t, app, http.MethodGet, "/api/v1/notifications", tokAdmin, nil)
	if stNotif != http.StatusOK {
		t.Fatalf("expected 200 GET /notifications, got %d", stNotif)
	}
	listData, _ := bodyNotif["data"].([]any)
	if len(listData) != 1 {
		t.Fatalf("expected 1 self notification for usr-admin, got %d", len(listData))
	}
	if stRead, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/notifications/notif-own/read", tokAdmin, nil); stRead != http.StatusOK {
		t.Fatalf("expected 200 PATCH /notifications/notif-own/read, got %d", stRead)
	}
	if stReadOther, _ := doRouteReq(t, app, http.MethodPatch, "/api/v1/notifications/notif-other/read", tokAdmin, nil); !errors.Is(errs.ErrNotFound, nil) && stReadOther != http.StatusNotFound {
		t.Fatalf("expected 404 reading another user's notification, got %d", stReadOther)
	}

	// Reports
	if stRep1, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/reports/access-summary", tokAdmin, nil); stRep1 != http.StatusOK {
		t.Fatalf("expected 200 GET /reports/access-summary, got %d", stRep1)
	}
	if stRep2, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/reports/risk-score-trend", tokAdmin, nil); stRep2 != http.StatusOK {
		t.Fatalf("expected 200 GET /reports/risk-score-trend, got %d", stRep2)
	}
}

type routeMemAccessReviewRepo struct{}

func (r *routeMemAccessReviewRepo) ListInTenant(_ context.Context, _ string) ([]domain.AccessReview, error) {
	return []domain.AccessReview{}, nil
}
func (r *routeMemAccessReviewRepo) GetByIDInTenant(_ context.Context, _, _ string) (*domain.AccessReview, error) {
	return nil, nil
}
func (r *routeMemAccessReviewRepo) CreateCampaignWithTenantRoles(_ context.Context, _ *domain.AccessReview) error {
	return nil
}
func (r *routeMemAccessReviewRepo) GetItemInTenant(_ context.Context, _, _, _ string) (*domain.AccessReviewItem, error) {
	return nil, nil
}
func (r *routeMemAccessReviewRepo) CertifyItemConditional(_ context.Context, _, _, _, _ string, _ time.Time) (bool, error) {
	return false, nil
}
func (r *routeMemAccessReviewRepo) CompleteCampaignIfAllDecided(_ context.Context, _ string) (bool, error) {
	return false, nil
}

type routeMemSupportRecRepo struct{}

func (r *routeMemSupportRecRepo) ListInTenant(_ context.Context, _ string) ([]domain.SupportRecoveryRequest, error) {
	return []domain.SupportRecoveryRequest{}, nil
}
func (r *routeMemSupportRecRepo) GetByIDInTenant(_ context.Context, _, _ string) (*domain.SupportRecoveryRequest, error) {
	return nil, nil
}
func (r *routeMemSupportRecRepo) Create(_ context.Context, _ *domain.SupportRecoveryRequest) error {
	return nil
}
func (r *routeMemSupportRecRepo) DecideConditional(_ context.Context, _, _, _, _ string, _ time.Time) (bool, error) {
	return false, nil
}

func TestAccessReviewsAndSupportRecoveryListRequireRBAC(t *testing.T) {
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
			"ten-1:usr-cust": {
				MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:profile:read"},
			},
			"ten-1:usr-reviewer": {
				MembershipID: "mem-rev", TenantID: "ten-1", UserID: "usr-reviewer",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"iga:review:certify"},
			},
			"ten-1:usr-support": {
				MembershipID: "mem-sup", TenantID: "ten-1", UserID: "usr-support",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"support:recovery:initiate"},
			},
		},
	}

	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	revUC := usecases.NewAccessReviewUsecase(&routeMemAccessReviewRepo{}, nil, authZRepo, nil, nil, nil, nil)
	recUC := usecases.NewSupportRecoveryUsecase(&routeMemSupportRecRepo{}, nil, nil, authZRepo, nil, sessStore, nil, nil, nil)

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		AccessReviewHandler:    handlers.NewAccessReviewHandler(revUC),
		SupportRecoveryHandler: handlers.NewSupportRecoveryHandler(recUC),
		SessionStore:           sessStore,
		OpaqueMgr:              opaqueMgr,
		AuthZEvaluator:         authZEval,
	})

	tokCust := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-cust", "ten-1", false)
	tokReviewer := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-reviewer", "ten-1", false)
	tokSupport := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-support", "ten-1", false)

	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/access-reviews", tokCust, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for customer on GET /access-reviews, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/support/recovery-requests", tokCust, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for customer on GET /support/recovery-requests, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/access-reviews", tokSupport, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for support user on GET /access-reviews, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/support/recovery-requests", tokReviewer, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for reviewer on GET /support/recovery-requests, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/access-reviews", tokReviewer, nil); st != http.StatusOK {
		t.Fatalf("expected 200 for authorized reviewer on GET /access-reviews, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/support/recovery-requests", tokSupport, nil); st != http.StatusOK {
		t.Fatalf("expected 200 for authorized support maker on GET /support/recovery-requests, got %d", st)
	}
}

type routeKYCQueueRepo struct {
	verifs []*domain.KYCVerification
}

func (m *routeKYCQueueRepo) GetLatestByTenantUser(_ context.Context, tenantID, userID string) (*domain.KYCVerification, error) {
	for i := len(m.verifs) - 1; i >= 0; i-- {
		if m.verifs[i].TenantID == tenantID && m.verifs[i].UserID == userID {
			cp := *m.verifs[i]
			return &cp, nil
		}
	}
	return nil, nil
}
func (m *routeKYCQueueRepo) StoreVerification(_ context.Context, kyc *domain.KYCVerification) error {
	cp := *kyc
	m.verifs = append(m.verifs, &cp)
	return nil
}
func (m *routeKYCQueueRepo) UpdateVerificationStatusConditional(context.Context, string, string, string, string, string, string, time.Time) (bool, error) {
	return false, nil
}
func (m *routeKYCQueueRepo) StoreDocument(context.Context, *domain.KYCDocument) error { return nil }
func (m *routeKYCQueueRepo) ListDocumentsByVerificationID(context.Context, string) ([]domain.KYCDocument, error) {
	return []domain.KYCDocument{}, nil
}
func (m *routeKYCQueueRepo) UpdateUserKYCStatus(context.Context, string, string) error { return nil }
func (m *routeKYCQueueRepo) UpsertVerificationIdentity(_ context.Context, tenantID, verificationID, nikBlindIdx, identityEnc, dekRef string) error {
	for _, v := range m.verifs {
		if v.ID == verificationID && v.TenantID == tenantID && v.Status == "Pending" {
			v.NIKBlindIdx = nikBlindIdx
			v.IdentityDataEnc = identityEnc
			v.IdentityDEKKMSRef = dekRef
			return nil
		}
	}
	return errs.ErrConflict
}
func (m *routeKYCQueueRepo) ExistsActiveNIKForOtherUser(_ context.Context, tenantID, nikBlindIdx, excludeUserID string) (bool, error) {
	for _, v := range m.verifs {
		if v.TenantID == tenantID && v.NIKBlindIdx == nikBlindIdx && v.UserID != excludeUserID && (v.Status == "Pending" || v.Status == "Verified") {
			return true, nil
		}
	}
	return false, nil
}
func (m *routeKYCQueueRepo) ListVerificationsByTenant(_ context.Context, tenantID, status string, limit, offset int) ([]domain.KYCVerification, int, error) {
	out := make([]domain.KYCVerification, 0)
	for _, v := range m.verifs {
		if v.TenantID == tenantID && (status == "" || v.Status == status) {
			out = append(out, *v)
		}
	}
	total := len(out)
	if offset >= len(out) {
		return []domain.KYCVerification{}, total, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], total, nil
}

type routeKYCUserRepo struct {
	users map[string]*domain.IAMUser
}

func (m *routeKYCUserRepo) ListByTenant(context.Context, string) ([]domain.IAMUser, error) { return nil, nil }
func (m *routeKYCUserRepo) GetByID(_ context.Context, id string) (*domain.IAMUser, error) {
	return m.users[id], nil
}
func (m *routeKYCUserRepo) GetByIDInTenant(_ context.Context, tenantID, id string) (*domain.IAMUser, error) {
	u := m.users[id]
	if u != nil && u.TenantID == tenantID {
		return u, nil
	}
	return nil, nil
}
func (m *routeKYCUserRepo) GetByEmailBlindIdx(context.Context, string) (*domain.IAMUser, error) { return nil, nil }
func (m *routeKYCUserRepo) GetByPhoneBlindIdx(context.Context, string) (*domain.IAMUser, error) { return nil, nil }
func (m *routeKYCUserRepo) GetByEmail(context.Context, string) (*domain.IAMUser, error)         { return nil, nil }
func (m *routeKYCUserRepo) GetByUsername(context.Context, string) (*domain.IAMUser, error)      { return nil, nil }
func (m *routeKYCUserRepo) List(context.Context, domain.UserFilter) ([]domain.IAMUser, int, error) {
	return nil, 0, nil
}
func (m *routeKYCUserRepo) Store(context.Context, *domain.IAMUser) error  { return nil }
func (m *routeKYCUserRepo) Update(context.Context, *domain.IAMUser) error { return nil }
func (m *routeKYCUserRepo) Delete(context.Context, string) error          { return nil }
func (m *routeKYCUserRepo) UpdateFailedAttempts(context.Context, string, int, *time.Time) error {
	return nil
}
func (m *routeKYCUserRepo) UpdatePassword(context.Context, string, string, *time.Time) error {
	return nil
}
func (m *routeKYCUserRepo) UpdateContact(context.Context, string, string, string, string, time.Time) error {
	return nil
}
func (m *routeKYCUserRepo) SetMFAEnabled(context.Context, string, bool) error { return nil }

func TestKYCIdentityAndQueueRoutesRBAC(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	kms, err := security.NewLocalKMS("test-kyc-route-kms-secret")
	if err != nil {
		t.Fatal(err)
	}

	authZRepo := &routeMemAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-cust": {
				MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:kyc:submit", "ciam:profile:read"},
			},
			"ten-1:usr-rev": {
				MembershipID: "mem-rev", TenantID: "ten-1", UserID: "usr-rev",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read"},
			},
		},
	}
	authZEval := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	kycRepo := &routeKYCQueueRepo{}
	userRepo := &routeKYCUserRepo{users: map[string]*domain.IAMUser{
		"usr-cust": {ID: "usr-cust", TenantID: "ten-1", Name: "Alice", KYCStatus: "Pending"},
	}}
	kycUC := usecases.NewKYCUsecaseWithDeps(usecases.KYCUsecaseDeps{
		KYCRepo:       kycRepo,
		IdentityRepo:  kycRepo,
		UserRepo:      userRepo,
		AuthZRepo:     authZRepo,
		AuthZ:         authZEval,
		KMS:           kms,
		BlindIndexKey: []byte("test-blind-index-key-32-bytes-min!!"),
	})

	app := fiber.New(fiber.Config{Immutable: true})
	RegisterHandlers(app, HandlerContainer{
		KYCHandler:     handlers.NewKYCHandler(kycUC),
		SessionStore:   sessStore,
		OpaqueMgr:      opaqueMgr,
		AuthZEvaluator: authZEval,
	})

	tokCust := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-cust", "ten-1", false)
	tokRev := issueRouteTestToken(t, opaqueMgr, sessStore, "usr-rev", "ten-1", false)

	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/kyc/verifications", tokCust, nil); st != http.StatusForbidden {
		t.Fatalf("expected 403 for customer on GET /kyc/verifications, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodPut, "/api/v1/users/usr-cust/kyc/profile", tokCust, map[string]any{
		"nik":              "3171012345678901",
		"fullName":         "Alice Route",
		"acceptKycConsent": true,
	}); st != http.StatusOK {
		t.Fatalf("expected 200 on PUT /users/:id/kyc/profile, got %d", st)
	}
	if st, _ := doRouteReq(t, app, http.MethodGet, "/api/v1/kyc/verifications?status=Pending", tokRev, nil); st != http.StatusOK {
		t.Fatalf("expected 200 for reviewer on GET /kyc/verifications, got %d", st)
	}
}
