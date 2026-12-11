package repositories

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func TestLegacyPromotedModules_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenA := "71111111-1111-7111-8111-00000000000a"
	tenB := "71111111-1111-7111-8111-00000000000b"
	usrAdminA := "72222222-2222-7222-8222-000000000001"
	usrAdminB := "72222222-2222-7222-8222-000000000002"
	memAdminA := "73333333-3333-7333-8333-000000000001"
	memAdminB := "73333333-3333-7333-8333-000000000002"
	roleAdminA := "74444444-4444-7444-8444-000000000001"
	roleAdminB := "74444444-4444-7444-8444-000000000002"
	roleAuditA := "74444444-4444-7444-8444-000000000003"
	notifOwnerID := "75555555-5555-7555-8555-000000000001"
	notifOtherID := "75555555-5555-7555-8555-000000000002"

	var enrolledUserID string
	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE tenant_id IN (?, ?)`, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM notifications WHERE id IN (?, ?) OR tenant_id IN (?, ?)`, notifOwnerID, notifOtherID, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM notification_rules WHERE tenant_id IN (?, ?)`, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE role_id IN (?, ?, ?)`, roleAdminA, roleAdminB, roleAuditA)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (?, ?, ?)`, roleAdminA, roleAdminB, roleAuditA)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE id IN (?, ?, ?)`, roleAdminA, roleAdminB, roleAuditA)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE tenant_id IN (?, ?)`, tenA, tenB)
		if enrolledUserID != "" {
			_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id = ?`, enrolledUserID)
		}
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?)`, usrAdminA, usrAdminB)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id IN (?, ?)`, tenA, tenB)
	}
	cleanup()
	t.Cleanup(cleanup)

	ensureTestPermissions(t, ctx, db, []string{
		"iam:member:read", "iam:member:manage", "rbac:role:assign",
		"audit:log:read", "audit:report:export", "tenant:policy:manage",
	})
	for _, tc := range []struct{ id, slug, name string }{
		{tenA, "prom-ten-a", "Promoted A"},
		{tenB, "prom-ten-b", "Promoted B"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, tenant_authz_version, security_policy) VALUES (?, ?, ?, 'active', 1, JSON_OBJECT())`, tc.id, tc.slug, tc.name); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []struct{ id, tid, name, idx string }{
		{usrAdminA, tenA, "prom_admin_a", strings.Repeat("aa", 32)},
		{usrAdminB, tenB, "prom_admin_b", strings.Repeat("bb", 32)},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, kyc_status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'Verified', 'kms://t')`, u.id, u.tid, u.name, u.name, u.idx); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, tid, uid string }{{memAdminA, tenA, usrAdminA}, {memAdminB, tenB, usrAdminB}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status, department) VALUES (?, ?, ?, 1, 'active', 'SecOps')`, m.id, m.tid, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ id, tid, name string }{
		{roleAdminA, tenA, "tenant_admin_a"},
		{roleAdminB, tenB, "tenant_admin_b"},
		{roleAuditA, tenA, "auditor_a"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, actor_type, role_version, is_privileged, is_system) VALUES (?, ?, ?, ?, 'workforce', 1, 0, 0)`, r.id, r.tid, r.name, r.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id) SELECT ?, id FROM permissions WHERE code IN ('iam:member:read','iam:member:manage','rbac:role:assign','audit:log:read','audit:report:export','tenant:policy:manage')`, roleAdminA); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id) SELECT ?, id FROM permissions WHERE code IN ('iam:member:read','iam:member:manage')`, roleAdminB); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id) SELECT ?, id FROM permissions WHERE code IN ('audit:log:read','audit:report:export')`, roleAuditA); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by) VALUES ('76666666-6666-7666-8666-000000000001', ?, ?, 'direct', ?)`, memAdminA, roleAdminA, usrAdminA); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by) VALUES ('76666666-6666-7666-8666-000000000002', ?, ?, 'direct', ?)`, memAdminB, roleAdminB, usrAdminB); err != nil {
		t.Fatal(err)
	}

	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	kms, _ := security.NewLocalKMS("mysql-test-kms-secret-32-bytes!!")
	blindKey := []byte("mysql-test-blind-index-key-32b!")

	uow := NewUnitOfWork(db)
	userRepo := NewUserRepositoryWithBlindIndex(db, blindKey)
	tenantRepo := NewTenantRepository(db)
	roleRepo := NewRoleRepository(db)
	sessionRepo := NewSessionRepository(db)
	authZRepo := NewAuthZRepository(db)
	auditRepo := NewAuditRepository(db)
	notifRepo := NewNotificationRepository(db)
	reportRepo := NewReportRepository(db)
	epochPub := usecases.NewAuthZEpochPublisher(sessStore, authzCache, nil)

	userUC := usecases.NewUserUsecaseWithDeps(usecases.UserUsecaseDeps{
		UserRepo:     userRepo,
		TenantRepo:   tenantRepo,
		RoleRepo:     roleRepo,
		SessionRepo:  sessionRepo,
		SessionStore: sessStore,
		AuthZRepo:    authZRepo,
		AuditRepo:    auditRepo,
		UoW:          uow,
		EpochPub:     epochPub,
		KMS:          kms,
		BlindIdxKey:  blindKey,
	})
	auditUC := usecases.NewAuditUsecase(auditRepo)
	notifUC := usecases.NewNotificationUsecaseWithDeps(notifRepo, authZRepo, uow)
	reportUC := usecases.NewReportUsecase(reportRepo)

	ctxAdminA := ctxutil.WithActor(ctx, ctxutil.ActorContext{
		UserID: usrAdminA, MembershipID: memAdminA, TenantID: tenA, ActorType: "workforce",
		AuthZTenantVersion: 1, AuthZMemberVersion: 1,
	})
	ctxAdminB := ctxutil.WithActor(ctx, ctxutil.ActorContext{
		UserID: usrAdminB, MembershipID: memAdminB, TenantID: tenB, ActorType: "workforce",
		AuthZTenantVersion: 1, AuthZMemberVersion: 1,
	})

	// 1. Directory enroll + role assignment + cross-tenant isolation + KYC override block
	enrolled, err := userUC.EnrollPrincipal(ctxAdminA, "Audrey Staff", "audrey@prom.test", "auditor_a", "Audit", "")
	if err != nil {
		t.Fatalf("EnrollPrincipal failed: %v", err)
	}
	enrolledUserID = enrolled.ID

	gotA, err := userUC.GetPrincipal(ctxAdminA, enrolled.ID)
	if err != nil || gotA == nil || gotA.Email != "audrey@prom.test" || gotA.Role != "auditor_a" {
		t.Fatalf("expected decrypted email and role auditor_a in tenA, got %+v (err=%v)", gotA, err)
	}
	if _, err := userUC.GetPrincipal(ctxAdminB, enrolled.ID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant GetPrincipal, got %v", err)
	}

	kycVerified := "Verified"
	if _, err := userUC.PatchPrincipal(ctxAdminA, enrolled.ID, nil, &kycVerified, nil, nil, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when patching kycStatus via /users, got %v", err)
	}

	// Suspend -> verify membership epoch bumped & offboard/decommission works
	suspended := "Suspended"
	if _, err := userUC.PatchPrincipal(ctxAdminA, enrolled.ID, &suspended, nil, nil, nil, ""); err != nil {
		t.Fatalf("PatchPrincipal suspend failed: %v", err)
	}
	if err := userUC.DecommissionPrincipal(ctxAdminA, enrolled.ID, ""); err != nil {
		t.Fatalf("DecommissionPrincipal failed: %v", err)
	}
	var mStatus string
	var mVer int64
	if err := db.QueryRowContext(ctx, `SELECT status, authz_version FROM tenant_memberships WHERE tenant_id = ? AND user_id = ?`, tenA, enrolled.ID).Scan(&mStatus, &mVer); err != nil {
		t.Fatal(err)
	}
	if mStatus != "offboarded" || mVer < 3 {
		t.Fatalf("expected offboarded status and bumped authz_version >= 3, got status=%s ver=%d", mStatus, mVer)
	}

	// 2. Partitioned audit logs: PII redaction + tenant isolation + chain verification
	if _, err := auditUC.RecordAction(ctxAdminA, usrAdminA, usrAdminA, "secret.check", "vault-1", "CRITICAL", "10.0.0.1"); err != nil {
		t.Fatalf("RecordAction failed: %v", err)
	}
	if err := auditRepo.Store(ctx, &domain.AuditLog{
		ID:             "77777777-7777-7777-8777-000000000001",
		TenantID:       tenA,
		Timestamp:      time.Now().UTC(),
		ActorID:        usrAdminA,
		Action:         "pii.test",
		TargetResource: "res-1",
		Severity:       "INFO",
		Outcome:        "success",
		RedactedPayload: `{"password":"super-secret","email":"leak@test.com","note":"safe"}`,
	}); err != nil {
		t.Fatalf("Store audit with PII payload failed: %v", err)
	}
	trailsA, err := auditUC.GetAuditTrail(ctxAdminA, "", 50)
	if err != nil || len(trailsA) < 3 {
		t.Fatalf("expected >= 3 audit logs in tenA, got %d (err=%v)", len(trailsA), err)
	}
	foundRedacted := false
	for _, tr := range trailsA {
		if tr.Action == "pii.test" {
			if strings.Contains(tr.RedactedPayload, "super-secret") || strings.Contains(tr.RedactedPayload, "leak@test.com") || !strings.Contains(tr.RedactedPayload, "[REDACTED]") {
				t.Fatalf("expected PII redacted in redacted_payload JSON, got %s", tr.RedactedPayload)
			}
			foundRedacted = true
		}
	}
	if !foundRedacted {
		t.Fatalf("expected pii.test log row in tenA")
	}
	if trailsB, err := auditUC.GetAuditTrail(ctxAdminB, "", 50); err != nil || len(trailsB) != 0 {
		t.Fatalf("expected 0 tenA audit logs visible to tenB, got %d (err=%v)", len(trailsB), err)
	}
	signRes, err := auditUC.SignAndVerifyLogs(ctxAdminA)
	if err != nil || signRes["chainIntegrity"] != "VALID" {
		t.Fatalf("expected valid chain integrity in tenA, got %+v (err=%v)", signRes, err)
	}

	// 3. Notifications & Rules (migration 000007): duplicate rule -> 409, self-only inbox, MarkAsRead
	if _, err := notifUC.CreateRule(ctxAdminA, domain.NotificationRule{
		EventName: "member.decommissioned", Severity: "Critical", Channel: "EMAIL", IsActive: true,
	}); err != nil {
		t.Fatalf("CreateRule failed: %v", err)
	}
	if _, err := notifUC.CreateRule(ctxAdminA, domain.NotificationRule{
		EventName: "member.decommissioned", Severity: "Critical", Channel: "EMAIL", IsActive: true,
	}); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate rule in same tenant, got %v", err)
	}
	if err := notifRepo.StoreNotification(ctx, &domain.Notification{
		ID: notifOwnerID, TenantID: tenA, UserID: usrAdminA, Title: "Own", Message: "m1", Channel: "IN_APP", Severity: "Medium", Status: "SENT", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := notifRepo.StoreNotification(ctx, &domain.Notification{
		ID: notifOtherID, TenantID: tenB, UserID: usrAdminB, Title: "OtherTen", Message: "m2", Channel: "IN_APP", Severity: "Medium", Status: "SENT", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	ownList, err := notifUC.ListNotifications(ctxAdminA, "")
	if err != nil || len(ownList) != 1 || ownList[0].ID != notifOwnerID {
		t.Fatalf("expected only own notification in tenA, got %+v (err=%v)", ownList, err)
	}
	if err := notifUC.MarkAsRead(ctxAdminA, notifOwnerID); err != nil {
		t.Fatalf("MarkAsRead own notification failed: %v", err)
	}
	if err := notifUC.MarkAsRead(ctxAdminA, notifOtherID); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound marking other tenant/user notification read, got %v", err)
	}

	// 4. Tenant-scoped Reports (uses user_roles -> roles, not legacy iam_users.role)
	summaryA, err := reportUC.GetAccessSummary(ctxAdminA)
	if err != nil || summaryA == nil || summaryA.TotalUsers != 2 || summaryA.RoleDistribution["auditor_a"] != 1 {
		t.Fatalf("unexpected tenA access summary: %+v (err=%v)", summaryA, err)
	}
	trendsA, err := reportUC.GetRiskTrend(ctxAdminA)
	if err != nil || len(trendsA) == 0 || trendsA[0].CriticalLogs < 2 {
		t.Fatalf("expected >= 2 CRITICAL logs in tenA risk trend, got %+v (err=%v)", trendsA, err)
	}
}
