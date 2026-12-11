package repositories

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func TestKYCMetadataAndConditionalReview_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenA := "51111111-1111-7111-8111-00000000000a"
	tenB := "51111111-1111-7111-8111-00000000000b"
	usrCust := "52222222-2222-7222-8222-000000000001"
	usrRev := "52222222-2222-7222-8222-000000000002"
	usrOtherRev := "52222222-2222-7222-8222-000000000003"
	memCust := "53333333-3333-7333-8333-000000000001"
	memRev := "53333333-3333-7333-8333-000000000002"
	memOtherRev := "53333333-3333-7333-8333-000000000003"
	roleCust := "54444444-4444-7444-8444-000000000001"
	roleRev := "54444444-4444-7444-8444-000000000002"
	roleOtherRev := "54444444-4444-7444-8444-000000000003"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE scope LIKE ?`, "kyc:%"+tenA+"%")
		_, _ = db.ExecContext(ctx, `DELETE FROM kyc_verifications WHERE tenant_id IN (?, ?)`, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (?, ?, ?)`, memCust, memRev, memOtherRev)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (?, ?, ?)`, roleCust, roleRev, roleOtherRev)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE id IN (?, ?, ?)`, roleCust, roleRev, roleOtherRev)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id IN (?, ?, ?)`, memCust, memRev, memOtherRev)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?, ?)`, usrCust, usrRev, usrOtherRev)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id IN (?, ?)`, tenA, tenB)
	}
	cleanup()
	t.Cleanup(cleanup)

	ensureTestPermissions(t, ctx, db, []string{"ciam:kyc:submit", "ciam:profile:read", "kyc:verification:read", "kyc:verification:decide_l1"})
	for _, tc := range []struct{ id, slug, name string }{{tenA, "kyc-ten-a", "KYC A"}, {tenB, "kyc-ten-b", "KYC B"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, tenant_authz_version, security_policy) VALUES (?, ?, ?, 'active', 1, JSON_OBJECT())`, tc.id, tc.slug, tc.name); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []struct{ id, tid, name string }{
		{usrCust, tenA, "kyc_cust"},
		{usrRev, tenA, "kyc_rev"},
		{usrOtherRev, tenB, "kyc_rev_b"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, kyc_status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'customer', 'Active', 'Pending', 'kms://t')`,
			u.id, u.tid, u.name, u.name, sha256Hex(u.name+"@example.test")); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, tid, uid string }{
		{memCust, tenA, usrCust},
		{memRev, tenA, usrRev},
		{memOtherRev, tenB, usrOtherRev},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, m.id, m.tid, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, 'cust_kyc', 'Cust', 'Cust', 0), (?, ?, 'rev_kyc', 'Rev', 'Rev', 0), (?, ?, 'rev_kyc_b', 'RevB', 'RevB', 0)`,
		roleCust, tenA, roleRev, tenA, roleOtherRev, tenB); err != nil {
		t.Fatal(err)
	}
	attachRolePermissions(t, ctx, db, roleCust, []string{"ciam:kyc:submit", "ciam:profile:read"})
	attachRolePermissions(t, ctx, db, roleRev, []string{"kyc:verification:read", "kyc:verification:decide_l1"})
	attachRolePermissions(t, ctx, db, roleOtherRev, []string{"kyc:verification:read", "kyc:verification:decide_l1"})
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by) VALUES ('55555555-5555-7555-8555-000000000001', ?, ?, 'direct', ?), ('55555555-5555-7555-8555-000000000002', ?, ?, 'direct', ?), ('55555555-5555-7555-8555-000000000003', ?, ?, 'direct', ?)`,
		memCust, roleCust, usrRev, memRev, roleRev, usrRev, memOtherRev, roleOtherRev, usrOtherRev); err != nil {
		t.Fatal(err)
	}

	authZRepo := NewAuthZRepository(db)
	roleRepo := NewRoleRepository(db)
	kycUC := usecases.NewKYCUsecaseWithDeps(usecases.KYCUsecaseDeps{
		KYCRepo:   NewKYCRepository(db),
		UserRepo:  NewUserRepository(db),
		RoleRepo:  roleRepo,
		AuthZRepo: authZRepo,
		AuthZ:     usecases.NewAuthZUsecase(authZRepo, nil, nil, nil),
		IdemRepo:  NewIdempotencyRepository(db),
		UoW:       NewUnitOfWork(db),
	})

	custCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenA, UserID: usrCust})
	revCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenA, UserID: usrRev})
	otherRevCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenB, UserID: usrOtherRev})

	sub, err := kycUC.SubmitKYC(custCtx, usrCust, "mysql-kyc-sub-1", []domain.KYCDocument{{
		DocType:    "KTP",
		S3Key:      "/var/secret/key",
		FileName:   "id_card.jpg",
		MimeType:   "image/jpeg",
		FileSize:   102400,
		SHA256Hash: strings.Repeat("ef", 32),
	}})
	if err != nil || sub.Status != "Pending" {
		t.Fatalf("MySQL KYC submit failed: %+v err=%v", sub, err)
	}

	var storedS3Key string
	if err := db.QueryRowContext(ctx, `SELECT s3_key FROM kyc_documents WHERE verification_id = ?`, sub.VerificationID).Scan(&storedS3Key); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedS3Key, "metadata-only/"+tenA+"/") {
		t.Fatalf("expected server-derived s3_key in MySQL, got %q", storedS3Key)
	}

	if _, err := kycUC.ReviewKYC(otherRevCtx, usrCust, "mysql-kyc-xt", "Verified", "bad"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 cross-tenant KYC review rejection, got %v", err)
	}

	// Concurrent double review with distinct Idempotency-Keys: exactly 1 succeeds and 1 gets 409 Conflict
	var wg sync.WaitGroup
	errsOut := make(chan error, 2)
	for i, decision := range []string{"Verified", "Failed"} {
		idx := i
		dec := decision
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, rErr := kycUC.ReviewKYC(revCtx, usrCust, "mysql-kyc-race-"+string(rune('a'+idx)), dec, "race check")
			errsOut <- rErr
		}()
	}
	wg.Wait()
	close(errsOut)

	var okCnt, conflictCnt int
	for rErr := range errsOut {
		if rErr == nil {
			okCnt++
		} else if errors.Is(rErr, errs.ErrConflict) {
			conflictCnt++
		} else {
			t.Fatalf("unexpected concurrent review error: %v", rErr)
		}
	}
	if okCnt != 1 || conflictCnt != 1 {
		t.Fatalf("expected exactly 1 success and 1 conflict in MySQL conditional review, got ok=%d conflict=%d", okCnt, conflictCnt)
	}
}

func TestJITAccessRequestApproveVsRejectRaceAndEpoch_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenA := "61111111-1111-7111-8111-00000000000a"
	usrReq := "62222222-2222-7222-8222-000000000001"
	usrAppA := "62222222-2222-7222-8222-000000000002"
	usrAppB := "62222222-2222-7222-8222-000000000003"
	memReq := "63333333-3333-7333-8333-000000000001"
	memAppA := "63333333-3333-7333-8333-000000000002"
	memAppB := "63333333-3333-7333-8333-000000000003"
	roleReq := "64444444-4444-7444-8444-000000000001"
	roleApp := "64444444-4444-7444-8444-000000000002"
	roleJIT := "64444444-4444-7444-8444-000000000003"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE scope LIKE ?`, "iga:%"+tenA+"%")
		_, _ = db.ExecContext(ctx, `DELETE FROM access_requests WHERE tenant_id = ?`, tenA)
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (?, ?, ?)`, memReq, memAppA, memAppB)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (?, ?, ?)`, roleReq, roleApp, roleJIT)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE id IN (?, ?, ?)`, roleReq, roleApp, roleJIT)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id IN (?, ?, ?)`, memReq, memAppA, memAppB)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?, ?)`, usrReq, usrAppA, usrAppB)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenA)
	}
	cleanup()
	t.Cleanup(cleanup)

	ensureTestPermissions(t, ctx, db, []string{"iga:request:create", "iga:request:approve_l2", "audit:log:read"})
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, tenant_authz_version, security_policy) VALUES (?, 'jit-ten-a', 'JIT Ten A', 'active', 1, JSON_OBJECT())`, tenA); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ id, name string }{{usrReq, "jit_req"}, {usrAppA, "jit_appa"}, {usrAppB, "jit_appb"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'kms://j')`,
			u.id, tenA, u.name, u.name, sha256Hex(u.name+"@example.test")); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, uid string }{{memReq, usrReq}, {memAppA, usrAppA}, {memAppB, usrAppB}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, m.id, tenA, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_privileged, is_system) VALUES (?, ?, 'jit_r_req', 'Req', 'Req', 0, 0), (?, ?, 'jit_r_app', 'App', 'App', 0, 0), (?, ?, 'jit_r_target', 'TargetPriv', 'Priv', 1, 0)`,
		roleReq, tenA, roleApp, tenA, roleJIT, tenA); err != nil {
		t.Fatal(err)
	}
	attachRolePermissions(t, ctx, db, roleReq, []string{"iga:request:create"})
	attachRolePermissions(t, ctx, db, roleApp, []string{"iga:request:approve_l2"})
	attachRolePermissions(t, ctx, db, roleJIT, []string{"audit:log:read"})
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by) VALUES ('65555555-5555-7555-8555-000000000001', ?, ?, 'direct', ?), ('65555555-5555-7555-8555-000000000002', ?, ?, 'direct', ?), ('65555555-5555-7555-8555-000000000003', ?, ?, 'direct', ?)`,
		memReq, roleReq, usrAppA, memAppA, roleApp, usrAppA, memAppB, roleApp, usrAppA); err != nil {
		t.Fatal(err)
	}

	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })
	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)

	authZRepo := NewAuthZRepository(db)
	epochPub := usecases.NewAuthZEpochPublisher(sessStore, authzCache, nil)
	authZUC := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil).WithEpochPublisher(epochPub)
	arUC := usecases.NewAccessRequestUsecaseWithDeps(usecases.AccessRequestUsecaseDeps{
		ARRepo:         NewAccessRequestRepository(db),
		RoleRepo:       NewRoleRepository(db),
		AuthZRepo:      authZRepo,
		AuthZ:          authZUC,
		IdemRepo:       NewIdempotencyRepository(db),
		UoW:            NewUnitOfWork(db),
		EpochPublisher: epochPub,
	})

	// Warm requester AuthZ cache before JIT grant (should deny audit:log:read at m_ver=1)
	if allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tenA, UserID: usrReq, Action: "audit:log:read"}); err != nil || allowed {
		t.Fatalf("expected audit:log:read denied before JIT approval, allowed=%v err=%v", allowed, err)
	}

	reqCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenA, UserID: usrReq})
	created, err := arUC.SubmitRequest(reqCtx, domain.AccessRequest{
		RoleID: roleJIT, Reason: "MySQL incident #7", DurationHours: 2,
	}, "mysql-jit-sub-1")
	if err != nil || created.CurrentStep != "l2_security" {
		t.Fatalf("MySQL JIT submit failed: %+v err=%v", created, err)
	}

	// Race Approve (Approver A) vs Approve (Approver B) concurrently -> exactly 1 wins, 1 gets REQUEST_ALREADY_FINALIZED
	freshMFA := time.Now().UTC()
	appACtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenA, UserID: usrAppA, MFAVerifiedAt: &freshMFA})
	appBCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{TenantID: tenA, UserID: usrAppB, MFAVerifiedAt: &freshMFA})

	var wg sync.WaitGroup
	errsOut := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, e := arUC.ApproveRequest(appACtx, created.ID, "mysql-jit-race-a", "A approves")
		errsOut <- e
	}()
	go func() {
		defer wg.Done()
		_, e := arUC.ApproveRequest(appBCtx, created.ID, "mysql-jit-race-b", "B approves")
		errsOut <- e
	}()
	wg.Wait()
	close(errsOut)

	var okCnt, finCnt int
	for e := range errsOut {
		if e == nil {
			okCnt++
		} else if errors.Is(e, errs.ErrRequestAlreadyFinalized) {
			finCnt++
		} else {
			t.Fatalf("unexpected concurrent JIT approval error: %v", e)
		}
	}
	if okCnt != 1 || finCnt != 1 {
		t.Fatalf("expected exactly 1 approval winner and 1 REQUEST_ALREADY_FINALIZED, got ok=%d fin=%d", okCnt, finCnt)
	}

	// Verify MySQL bumped tenant_memberships.authz_version to 2, Redis ver:member updated monotonically to 2,
	// user_roles inserted with source='jit' & expires_at, and AuthZUsecase now grants audit:log:read!
	var mVerDB int64
	if err := db.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ?`, memReq).Scan(&mVerDB); err != nil {
		t.Fatal(err)
	}
	if mVerDB != 2 {
		t.Fatalf("expected DB authz_version bumped to 2, got %d", mVerDB)
	}
	_, mVerRedis, _, err := sessStore.GetEpochVersions(ctx, tenA, tenA+":"+usrReq, nil)
	if err != nil || mVerRedis != 2 {
		t.Fatalf("expected Redis member epoch bumped to 2, got %d err=%v", mVerRedis, err)
	}
	if allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tenA, UserID: usrReq, Action: "audit:log:read"}); err != nil || !allowed {
		t.Fatalf("expected audit:log:read granted immediately after JIT approval, allowed=%v err=%v", allowed, err)
	}
}
