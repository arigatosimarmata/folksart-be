package repositories

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

func TestDuplicateKeyMapsToErrConflict_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "81111111-1111-7111-8111-000000000001"
	tenDupID := "81111111-1111-7111-8111-000000000002"
	roleAID := "82222222-2222-7222-8222-000000000001"
	roleBID := "82222222-2222-7222-8222-000000000002"
	roleDupID := "82222222-2222-7222-8222-000000000003"
	polID := "83333333-3333-7333-8333-000000000001"
	polDupID := "83333333-3333-7333-8333-000000000002"
	sodID := "84444444-4444-7444-8444-000000000001"
	sodDupID := "84444444-4444-7444-8444-000000000002"
	usrID := "85555555-5555-7555-8555-000000000001"
	usrDupID := "85555555-5555-7555-8555-000000000002"
	notifRuleID := "86666666-6666-7666-8666-000000000001"
	notifRuleDupID := "86666666-6666-7666-8666-000000000002"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM notification_rules WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM sod_rules WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_policies WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?)`, usrID, usrDupID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id IN (?, ?)`, tenID, tenDupID)
	}
	cleanup()
	t.Cleanup(cleanup)

	now := time.Now().UTC()

	// 1. TenantRepository.CreateTenant duplicate slug -> ErrConflict
	tenantRepo := NewTenantRepository(db)
	if err := tenantRepo.CreateTenant(ctx, &domain.Tenant{
		ID:     tenID,
		Slug:   "rc2-dup-tenant",
		Name:   "RC2 Dup Tenant",
		Status: "active",
	}); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	err := tenantRepo.CreateTenant(ctx, &domain.Tenant{
		ID:     tenDupID,
		Slug:   "rc2-dup-tenant",
		Name:   "RC2 Dup Tenant 2",
		Status: "active",
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("TenantRepository.CreateTenant duplicate err = %v, want ErrConflict", err)
	}

	// 2. RoleRepository.Store duplicate (tenant_id, name) -> ErrConflict
	roleRepo := NewRoleRepository(db)
	if err := roleRepo.Store(ctx, &domain.Role{
		ID:          roleAID,
		TenantID:    tenID,
		Name:        "rc2_dup_role_a",
		DisplayName: "RC2 Role A",
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("seed role A: %v", err)
	}
	if err := roleRepo.Store(ctx, &domain.Role{
		ID:          roleBID,
		TenantID:    tenID,
		Name:        "rc2_dup_role_b",
		DisplayName: "RC2 Role B",
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("seed role B: %v", err)
	}
	err = roleRepo.Store(ctx, &domain.Role{
		ID:          roleDupID,
		TenantID:    tenID,
		Name:        "rc2_dup_role_a",
		DisplayName: "RC2 Role A Dup",
		CreatedAt:   now,
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("RoleRepository.Store duplicate err = %v, want ErrConflict", err)
	}

	// 3. PolicyRepository.Store duplicate (tenant_id, name) -> ErrConflict
	policyRepo := NewPolicyRepository(db)
	if err := policyRepo.Store(ctx, &domain.Policy{
		ID:              polID,
		TenantID:        tenID,
		Name:            "rc2_dup_policy",
		Effect:          "deny",
		ResourcePattern: "iam:role:*",
		ActionPattern:   "write",
		CELExpression:   "true",
		EnforcementMode: "dry_run",
		Priority:        10,
		IsActive:        true,
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	err = policyRepo.Store(ctx, &domain.Policy{
		ID:              polDupID,
		TenantID:        tenID,
		Name:            "rc2_dup_policy",
		Effect:          "deny",
		ResourcePattern: "iam:role:*",
		ActionPattern:   "write",
		CELExpression:   "true",
		EnforcementMode: "dry_run",
		Priority:        10,
		IsActive:        true,
		CreatedAt:       now,
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("PolicyRepository.Store duplicate err = %v, want ErrConflict", err)
	}

	// 4. SoDRepository.Store duplicate (tenant_id, role_a_id, role_b_id) -> ErrConflict
	sodRepo := NewSoDRepository(db)
	if err := sodRepo.Store(ctx, &domain.SoDRule{
		ID:              sodID,
		TenantID:        tenID,
		RuleCode:        "SOD_RC2_1",
		RoleAID:         roleAID,
		RoleBID:         roleBID,
		EnforcementMode: "block",
		Reason:          "test",
		IsActive:        true,
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("seed sod rule: %v", err)
	}
	err = sodRepo.Store(ctx, &domain.SoDRule{
		ID:              sodDupID,
		TenantID:        tenID,
		RuleCode:        "SOD_RC2_2",
		RoleAID:         roleBID, // swapped order tests canonical ordering too
		RoleBID:         roleAID,
		EnforcementMode: "block",
		Reason:          "dup",
		IsActive:        true,
		CreatedAt:       now,
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("SoDRepository.Store duplicate err = %v, want ErrConflict", err)
	}

	// 5. UserRepository.Store duplicate email_blind_idx -> ErrConflict
	userRepo := NewUserRepository(db)
	dupEmailBlind := strings.Repeat("cc", 32)
	if err := userRepo.Store(ctx, &domain.IAMUser{
		ID:              usrID,
		DefaultTenantID: tenID,
		Name:            "RC2 User",
		Username:        "rc2_user_1",
		EmailBlindIdx:   dupEmailBlind,
		EmailEnc:        "enc",
		UserType:        "customer",
		Status:          "Active",
		KYCStatus:       "Verified",
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	err = userRepo.Store(ctx, &domain.IAMUser{
		ID:              usrDupID,
		DefaultTenantID: tenID,
		Name:            "RC2 User Dup",
		Username:        "rc2_user_2",
		EmailBlindIdx:   dupEmailBlind,
		EmailEnc:        "enc2",
		UserType:        "customer",
		Status:          "Active",
		KYCStatus:       "Verified",
		CreatedAt:       now,
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("UserRepository.Store duplicate err = %v, want ErrConflict", err)
	}

	// 6. NotificationRepository.StoreRule duplicate (tenant_id, event_type) -> ErrConflict
	notifRepo := NewNotificationRepository(db)
	if err := notifRepo.StoreRule(ctx, &domain.NotificationRule{
		ID:        notifRuleID,
		TenantID:  tenID,
		EventName: "rc2.dup.event",
		Severity:  "Medium",
		Channel:   "EMAIL",
		IsActive:  true,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed notification rule: %v", err)
	}
	err = notifRepo.StoreRule(ctx, &domain.NotificationRule{
		ID:        notifRuleDupID,
		TenantID:  tenID,
		EventName: "rc2.dup.event",
		Severity:  "High",
		Channel:   "IN_APP",
		IsActive:  true,
		CreatedAt: now,
	})
	if !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("NotificationRepository.StoreRule duplicate err = %v, want ErrConflict", err)
	}
}

func TestIdempotencyRepositoryLifecycle_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()
	scope := "rc2-test-tenant:rc2-test-user:POST:/api/v1/roles"
	keyComplete := "rc2-idem-complete-01"
	keyRelease := "rc2-idem-release-01"
	keyExpire := "rc2-idem-expire-01"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE scope = ?`, scope)
	}
	cleanup()
	t.Cleanup(cleanup)

	repo := NewIdempotencyRepository(db)
	releaser, ok := repo.(domain.IdempotencyReleaser)
	if !ok {
		t.Fatal("IdempotencyRepository should implement domain.IdempotencyReleaser")
	}

	// Acquire -> conflict in progress -> Release -> re-Acquire -> Complete -> replay
	reqHash1 := strings.Repeat("11", 32)
	rec, acquired, err := repo.Acquire(ctx, scope, keyRelease, reqHash1, 5*time.Second)
	if err != nil || !acquired || rec != nil {
		t.Fatalf("initial Acquire(keyRelease) = (%+v, %v, %v), want (nil, true, nil)", rec, acquired, err)
	}
	rec, acquired, err = repo.Acquire(ctx, scope, keyRelease, reqHash1, 5*time.Second)
	if err != nil || acquired || rec == nil || rec.Status != "IN_PROGRESS" {
		t.Fatalf("duplicate Acquire while IN_PROGRESS = (%+v, %v, %v)", rec, acquired, err)
	}
	if err := releaser.Release(ctx, scope, keyRelease); err != nil {
		t.Fatalf("Release err = %v", err)
	}
	rec, acquired, err = repo.Acquire(ctx, scope, keyRelease, reqHash1, 5*time.Second)
	if err != nil || !acquired || rec != nil {
		t.Fatalf("re-Acquire after Release = (%+v, %v, %v), want (nil, true, nil)", rec, acquired, err)
	}

	// Complete & Replay against MySQL JSON column
	if _, acquired, err := repo.Acquire(ctx, scope, keyComplete, reqHash1, 5*time.Second); err != nil || !acquired {
		t.Fatalf("Acquire(keyComplete) = (%v, %v)", acquired, err)
	}
	wantBody := `{"data":{"id":"role-123"}}`
	if err := repo.Complete(ctx, scope, keyComplete, 201, wantBody); err != nil {
		t.Fatalf("Complete err = %v", err)
	}
	rec, acquired, err = repo.Acquire(ctx, scope, keyComplete, reqHash1, 5*time.Second)
	if err != nil || acquired || rec == nil {
		t.Fatalf("replay Acquire = (%+v, %v, %v)", rec, acquired, err)
	}
	if rec.Status != "COMPLETED" || rec.ResponseCode != 201 || !json.Valid([]byte(rec.ResponseBody)) {
		t.Fatalf("unexpected completed record: %+v", rec)
	}

	// Expired IN_PROGRESS lock reclamation
	if _, acquired, err := repo.Acquire(ctx, scope, keyExpire, reqHash1, 20*time.Millisecond); err != nil || !acquired {
		t.Fatalf("Acquire(keyExpire) = (%v, %v)", acquired, err)
	}
	time.Sleep(50 * time.Millisecond)
	reqHash2 := strings.Repeat("22", 32)
	rec, acquired, err = repo.Acquire(ctx, scope, keyExpire, reqHash2, 5*time.Second)
	if err != nil || !acquired || rec != nil {
		t.Fatalf("reclaim expired Acquire = (%+v, %v, %v), want (nil, true, nil)", rec, acquired, err)
	}
}

func TestKYCIdentityExtendedDocsAndQueue_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "87111111-1111-7111-8111-000000000001"
	usrA := "87222222-2222-7222-8222-000000000001"
	usrB := "87222222-2222-7222-8222-000000000002"
	verID := "87333333-3333-7333-8333-000000000001"
	docID := "87444444-4444-7444-8444-000000000001"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_consents WHERE user_id IN (?, ?)`, usrA, usrB)
		_, _ = db.ExecContext(ctx, `DELETE FROM kyc_verifications WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?)`, usrA, usrB)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenID)
	}
	cleanup()
	t.Cleanup(cleanup)

	if err := NewTenantRepository(db).CreateTenant(ctx, &domain.Tenant{
		ID: tenID, Slug: "rc3-kyc-tenant", Name: "RC3 KYC Tenant", Status: "active",
	}); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	userRepo := NewUserRepository(db)
	now := time.Now().UTC()
	for i, uid := range []string{usrA, usrB} {
		idx := strings.Repeat(string(rune('d'+i)), 64)
		if err := userRepo.Store(ctx, &domain.IAMUser{
			ID: uid, DefaultTenantID: tenID, Name: "KYC User", Username: "kyc_u_" + uid[len(uid)-1:],
			EmailBlindIdx: idx, EmailEnc: "enc", UserType: "customer", Status: "Active", KYCStatus: "Pending", CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed user %s: %v", uid, err)
		}
	}

	kycRepo := NewKYCRepository(db)
	idRepo, ok := kycRepo.(domain.KYCIdentityAndQueueRepository)
	if !ok {
		t.Fatal("KYCRepository must implement KYCIdentityAndQueueRepository")
	}

	blindIdx := security.BlindIndex([]byte("test-blind-key-32-bytes-minimum!!"), "3171012345678901")
	if err := kycRepo.StoreVerification(ctx, &domain.KYCVerification{
		ID: verID, TenantID: tenID, UserID: usrA, Status: "Pending",
		NIKBlindIdx: blindIdx, IdentityDataEnc: "enc-payload-v1", IdentityDEKKMSRef: "local-kms:v1:dek", SubmittedAt: now,
	}); err != nil {
		t.Fatalf("StoreVerification: %v", err)
	}
	if err := idRepo.UpsertVerificationIdentity(ctx, tenID, verID, blindIdx, "enc-payload-v2", "local-kms:v1:dek2"); err != nil {
		t.Fatalf("UpsertVerificationIdentity: %v", err)
	}

	// Extended docType NPWP + consent type 'kyc'
	if err := kycRepo.StoreDocument(ctx, &domain.KYCDocument{
		ID: docID, VerificationID: verID, DocType: "NPWP", BucketStage: "quarantine",
		S3Key: "quarantine/k", FileName: "npwp.pdf", MimeType: "application/pdf", FileSize: 123, SHA256Hash: strings.Repeat("a", 64), CreatedAt: now,
	}); err != nil {
		t.Fatalf("StoreDocument NPWP: %v", err)
	}
	if err := NewCredentialRepository(db).RecordConsents(ctx, []domain.UserConsent{{
		UserID: usrA, PolicyType: "kyc", PolicyVersion: "2026-12", IPAddress: "203.0.113.10", AcceptedAt: now,
	}}); err != nil {
		t.Fatalf("RecordConsents kyc: %v", err)
	}

	// Active NIK conflict check
	dupOther, err := idRepo.ExistsActiveNIKForOtherUser(ctx, tenID, blindIdx, usrB)
	if err != nil || !dupOther {
		t.Fatalf("ExistsActiveNIKForOtherUser(usrB) = (%v, %v), want (true, nil)", dupOther, err)
	}
	dupSelf, err := idRepo.ExistsActiveNIKForOtherUser(ctx, tenID, blindIdx, usrA)
	if err != nil || dupSelf {
		t.Fatalf("ExistsActiveNIKForOtherUser(usrA) = (%v, %v), want (false, nil)", dupSelf, err)
	}

	items, total, err := idRepo.ListVerificationsByTenant(ctx, tenID, "Pending", 10, 0)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("ListVerificationsByTenant = (len=%d, total=%d, err=%v)", len(items), total, err)
	}
	if items[0].IdentityDataEnc != "enc-payload-v2" || len(items[0].Documents) != 1 || items[0].Documents[0].DocType != "NPWP" {
		t.Fatalf("unexpected verification record from MySQL: %+v", items[0])
	}
}
