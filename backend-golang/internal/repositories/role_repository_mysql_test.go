package repositories

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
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
	_ "github.com/go-sql-driver/mysql"
	goredis "github.com/redis/go-redis/v9"
)

func openTestMySQL(t *testing.T) *sql.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("MYSQL_TEST_DSN"))
	if dsn == "" {
		t.Skip("MYSQL_TEST_DSN not set")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatalf("open mysql test dsn: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping mysql test dsn: %v", err)
	}
	return db
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func TestRoleAssignmentTenantIsolation_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenA := "11111111-1111-7111-8111-00000000000a"
	tenB := "11111111-1111-7111-8111-00000000000b"

	usrA1 := "22222222-2222-7222-8222-0000000000a1"
	usrA2 := "22222222-2222-7222-8222-0000000000a2"
	usrB1 := "22222222-2222-7222-8222-0000000000b1"
	usrDual := "22222222-2222-7222-8222-0000000000d1"
	usrAdminA := "22222222-2222-7222-8222-0000000000aa"

	memA1 := "33333333-3333-7333-8333-0000000000a1"
	memA2 := "33333333-3333-7333-8333-0000000000a2"
	memB1 := "33333333-3333-7333-8333-0000000000b1"
	memADual := "33333333-3333-7333-8333-0000000000da"
	memBDual := "33333333-3333-7333-8333-0000000000db"
	memAdminA := "33333333-3333-7333-8333-0000000000aa"

	roleA := "44444444-4444-7444-8444-00000000000a"
	roleB := "44444444-4444-7444-8444-00000000000b"
	roleAdminA := "44444444-4444-7444-8444-0000000000aa"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (?, ?, ?, ?, ?, ?) OR role_id IN (?, ?, ?)`,
			memA1, memA2, memB1, memADual, memBDual, memAdminA, roleA, roleB, roleAdminA)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (?, ?, ?)`, roleA, roleB, roleAdminA)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE id IN (?, ?, ?)`, roleA, roleB, roleAdminA)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id IN (?, ?, ?, ?, ?, ?)`, memA1, memA2, memB1, memADual, memBDual, memAdminA)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?, ?, ?, ?)`, usrA1, usrA2, usrB1, usrDual, usrAdminA)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id IN (?, ?)`, tenA, tenB)
	}
	cleanup()
	t.Cleanup(cleanup)

	for _, tc := range []struct {
		id   string
		slug string
		name string
	}{
		{tenA, "iso-tenant-a", "Isolation Tenant A"},
		{tenB, "iso-tenant-b", "Isolation Tenant B"},
	} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, ?, ?, 'active', 'ap-southeast-1', '{}')`,
			tc.id, tc.slug, tc.name); err != nil {
			t.Fatalf("seed tenant %s: %v", tc.slug, err)
		}
	}

	for _, tc := range []struct {
		id       string
		tenantID string
		username string
	}{
		{usrA1, tenA, "iso_user_a1"},
		{usrA2, tenA, "iso_user_a2"},
		{usrB1, tenB, "iso_user_b1"},
		{usrDual, tenA, "iso_user_dual"},
		{usrAdminA, tenA, "iso_admin_a"},
	} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc-email', 'workforce', 'Active', 'kms://test-dek')`,
			tc.id, tc.tenantID, tc.username, tc.username, sha256Hex(tc.username+"@example.test")); err != nil {
			t.Fatalf("seed user %s: %v", tc.username, err)
		}
	}

	for _, tc := range []struct {
		id       string
		tenantID string
		userID   string
	}{
		{memA1, tenA, usrA1},
		{memA2, tenA, usrA2},
		{memB1, tenB, usrB1},
		{memADual, tenA, usrDual},
		{memBDual, tenB, usrDual},
		{memAdminA, tenA, usrAdminA},
	} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`,
			tc.id, tc.tenantID, tc.userID); err != nil {
			t.Fatalf("seed membership %s: %v", tc.id, err)
		}
	}

	for _, tc := range []struct {
		id       string
		tenantID string
		name     string
	}{
		{roleA, tenA, "role_alpha"},
		{roleB, tenB, "role_beta"},
		{roleAdminA, tenA, "iso_admin_role"},
	} {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, ?, ?, 'Synthetic test role', 0)`,
			tc.id, tc.tenantID, tc.name, tc.name); err != nil {
			t.Fatalf("seed role %s: %v", tc.name, err)
		}
	}
	ensureTestPermissions(t, ctx, db, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleAdminA, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleA, []string{"audit:log:read"})
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, created_at) VALUES (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6))`,
		"55555555-5555-7555-8555-0000000000aa", memAdminA, roleAdminA, usrAdminA); err != nil {
		t.Fatalf("assign admin role: %v", err)
	}

	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	roleRepo := NewRoleRepository(db)
	permRepo := NewPermissionRepository(db)
	authZRepo := NewAuthZRepository(db)
	uow := NewUnitOfWork(db)
	uc := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:     roleRepo,
		PermRepo:     permRepo,
		AuthZRepo:    authZRepo,
		UoW:          uow,
		SessionStore: sessStore,
		AuthZCache:   authzCache,
	})
	ctxA := ctxutil.WithActor(ctx, ctxutil.ActorContext{
		UserID:             usrAdminA,
		TenantID:           tenA,
		AuthZTenantVersion: 1,
		AuthZMemberVersion: 1,
	})

	countUserRoles := func(memID string) int {
		var cnt int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE membership_id = ?`, memID).Scan(&cnt); err != nil {
			t.Fatalf("count user_roles %s: %v", memID, err)
		}
		return cnt
	}
	getAuthZVersion := func(memID string) uint64 {
		var v uint64
		if err := db.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ?`, memID).Scan(&v); err != nil {
			t.Fatalf("get authz_version %s: %v", memID, err)
		}
		return v
	}

	// 1. Same-tenant assignment via user_id succeeds; ignores spoofed operator and attributes actor.UserID
	if err := uc.AssignRole(ctxA, usrA1, roleA, "spoofed-operator"); err != nil {
		t.Fatalf("same-tenant assign by user_id failed: %v", err)
	}
	var recordedAssignedBy string
	if err := db.QueryRowContext(ctx, `SELECT assigned_by FROM user_roles WHERE membership_id = ? AND role_id = ?`, memA1, roleA).Scan(&recordedAssignedBy); err != nil {
		t.Fatalf("read assigned_by: %v", err)
	}
	if recordedAssignedBy != usrAdminA {
		t.Fatalf("expected assigned_by=%s (ignoring spoofed operator), got %s", usrAdminA, recordedAssignedBy)
	}
	if countUserRoles(memA1) != 1 || getAuthZVersion(memA1) != 2 {
		t.Fatalf("expected user_roles=1 and authz_version=2 for memA1, got count=%d ver=%d", countUserRoles(memA1), getAuthZVersion(memA1))
	}
	if _, mVer, _, err := sessStore.GetEpochVersions(ctx, tenA, tenA+":"+usrA1, nil); err != nil || mVer != 2 {
		t.Fatalf("expected Redis member epoch 2 after commit, got mVer=%d err=%v", mVer, err)
	}

	// 2. Same-tenant assignment via membership_id succeeds
	if err := uc.AssignRole(ctxA, memA2, roleA, ""); err != nil {
		t.Fatalf("same-tenant assign by membership_id failed: %v", err)
	}
	if countUserRoles(memA2) != 1 || getAuthZVersion(memA2) != 2 {
		t.Fatalf("expected user_roles=1 and authz_version=2 for memA2, got count=%d ver=%d", countUserRoles(memA2), getAuthZVersion(memA2))
	}

	// 3. Dual-tenant user assigned under tenant A mutates only tenant A membership
	if err := uc.AssignRole(ctxA, usrDual, roleA, ""); err != nil {
		t.Fatalf("same-tenant assign for dual user failed: %v", err)
	}
	if countUserRoles(memADual) != 1 || countUserRoles(memBDual) != 0 || getAuthZVersion(memBDual) != 1 {
		t.Fatalf("expected only memADual updated; got memADual=%d memBDual=%d memBDual.ver=%d", countUserRoles(memADual), countUserRoles(memBDual), getAuthZVersion(memBDual))
	}

	// 4. Cross-tenant target by user_id rejected with ErrNotFound & zero mutation
	if err := uc.AssignRole(ctxA, usrB1, roleA, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound assigning tenA role to tenB user_id, got %v", err)
	}
	if countUserRoles(memB1) != 0 || getAuthZVersion(memB1) != 1 {
		t.Fatalf("cross-tenant user_id caused mutation on memB1: count=%d ver=%d", countUserRoles(memB1), getAuthZVersion(memB1))
	}

	// 5. Cross-tenant target by membership_id rejected with ErrNotFound & zero mutation (both isolated & dual user's tenant B membership)
	for _, crossMemID := range []string{memB1, memBDual} {
		if err := uc.AssignRole(ctxA, crossMemID, roleA, ""); !errors.Is(err, errs.ErrNotFound) {
			t.Fatalf("expected ErrNotFound assigning tenA role to cross-tenant membership %s, got %v", crossMemID, err)
		}
		if countUserRoles(crossMemID) != 0 || getAuthZVersion(crossMemID) != 1 {
			t.Fatalf("cross-tenant membership %s mutated: count=%d ver=%d", crossMemID, countUserRoles(crossMemID), getAuthZVersion(crossMemID))
		}
	}

	// 6. Cross-tenant role rejected at both usecase and direct repository layers
	if err := uc.AssignRole(ctxA, usrA1, roleB, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound assigning tenB role under tenA actor, got %v", err)
	}
	if err := roleRepo.AssignRoleToUser(ctx, &domain.UserRole{
		ID:        "55555555-5555-7555-8555-000000000001",
		UserID:    usrA1,
		RoleID:    roleB,
		TenantID:  tenA,
		CreatedAt: time.Now().UTC(),
	}); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on direct repo AssignRoleToUser with cross-tenant role, got %v", err)
	}

	// 7. Direct repository boundary rejects cross-tenant membership_id and empty tenant_id
	if err := roleRepo.AssignRoleToUser(ctx, &domain.UserRole{
		ID:           "55555555-5555-7555-8555-000000000002",
		MembershipID: memB1,
		RoleID:       roleA,
		TenantID:     tenA,
		CreatedAt:    time.Now().UTC(),
	}); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on direct repo cross-tenant MembershipID, got %v", err)
	}
	if err := roleRepo.AssignRoleToUser(ctx, &domain.UserRole{
		ID:        "55555555-5555-7555-8555-000000000003",
		UserID:    usrA1,
		RoleID:    roleA,
		TenantID:  "",
		CreatedAt: time.Now().UTC(),
	}); !errors.Is(err, errs.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest on direct repo empty TenantID, got %v", err)
	}
	if countUserRoles(memB1) != 0 || getAuthZVersion(memB1) != 1 {
		t.Fatalf("memB1 mutated after direct repo checks: count=%d ver=%d", countUserRoles(memB1), getAuthZVersion(memB1))
	}
}

func explainPartitions(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(ctx, "EXPLAIN FORMAT=TRADITIONAL "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN failed for %q: %v", query, err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		t.Fatalf("EXPLAIN columns: %v", err)
	}
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var partitionsCol, typeCol, keyCol, rowsCol, extraCol string
	if !rows.Next() {
		t.Fatalf("EXPLAIN returned no rows for %q (err=%v)", query, rows.Err())
	}
	if err := rows.Scan(ptrs...); err != nil {
		t.Fatalf("EXPLAIN scan: %v", err)
	}
	for i, c := range cols {
		switch strings.ToLower(c) {
		case "partitions":
			partitionsCol = vals[i].String
		case "type":
			typeCol = vals[i].String
		case "key":
			keyCol = vals[i].String
		case "rows":
			rowsCol = vals[i].String
		case "extra":
			extraCol = vals[i].String
		}
	}
	t.Logf("EXPLAIN query=%q type=%s key=%s partitions=%s rows=%s extra=%s", query, typeCol, keyCol, partitionsCol, rowsCol, extraCol)
	return partitionsCol
}

func TestPartitionPruningRepresentativeSessions_MySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "aaaaaaaa-aaaa-7aaa-8aaa-000000000001"
	usrID := "bbbbbbbb-bbbb-7bbb-8bbb-000000000001"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM session_token_index WHERE session_id LIKE 'cccccccc-%'`)
		_, _ = db.ExecContext(ctx, `DELETE FROM user_sessions WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM audit_logs WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id = ?`, usrID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenID)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := db.ExecContext(ctx,
		`INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, 'prune-tenant', 'Prune Tenant', 'active', 'ap-southeast-1', '{}')`,
		tenID); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, 'Prune User', 'prune_user', ?, 'enc-email', 'workforce', 'Active', 'kms://test-dek')`,
		usrID, tenID, sha256Hex("prune_user@example.test")); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	sessRepo := NewSessionRepository(db)
	partitionBuckets := []struct {
		name string
		ts   time.Time
	}{
		{"p2026_12", time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)},
		{"p2027_01", time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)},
		{"p_future", time.Date(2027, 2, 20, 12, 0, 0, 0, time.UTC)},
	}

	var targetAccessHash, targetSessID string
	var targetCreatedAt time.Time
	seq := 1
	for bIdx, bucket := range partitionBuckets {
		for i := 0; i < 5; i++ {
			sessID := fmt.Sprintf("cccccccc-cccc-7ccc-8ccc-%012d", seq)
			createdAt := bucket.ts.Add(time.Duration(i) * time.Minute)
			accessHash := sha256Hex(fmt.Sprintf("access-%d", seq))
			refreshHash := sha256Hex(fmt.Sprintf("refresh-%d", seq))
			err := sessRepo.CreateWithTokenIndex(ctx, &domain.Session{
				ID:           sessID,
				CreatedAt:    createdAt,
				TenantID:     tenID,
				UserID:       usrID,
				ActorType:    "workforce",
				FamilyID:     fmt.Sprintf("fam-%d", bIdx),
				DeviceID:     fmt.Sprintf("dev-%d-%d", bIdx, i),
				Device:       "CLI Test Device",
				DeviceType:   "web",
				IPAddress:    "127.0.0.1",
				LastActiveAt: createdAt,
				IdleExpiresAt: createdAt.Add(30 * time.Minute),
				ExpiresAt:    createdAt.Add(24 * time.Hour),
			}, accessHash, refreshHash, createdAt.Add(15*time.Minute), createdAt.Add(24*time.Hour))
			if err != nil {
				t.Fatalf("CreateWithTokenIndex seq=%d: %v", seq, err)
			}

			auditID := fmt.Sprintf("dddddddd-dddd-7ddd-8ddd-%012d", seq)
			if _, err := db.ExecContext(ctx, `
				INSERT INTO audit_logs (id, created_at, partition_seq, record_hash, trace_id, outcome, source_ip, tenant_id, actor_id, action, target_resource, severity, redacted_payload)
				VALUES (?, ?, ?, ?, ?, 'success', '127.0.0.1', ?, ?, 'session.created', ?, 'INFO', '{}')
			`, auditID, createdAt, uint64(90000+seq), sha256Hex(auditID), "trace-"+sessID, tenID, usrID, "session/"+sessID); err != nil {
				t.Fatalf("seed audit_logs seq=%d: %v", seq, err)
			}

			if bucket.name == "p2027_01" && i == 2 {
				targetAccessHash = accessHash
				targetSessID = sessID
				targetCreatedAt = createdAt
			}
			seq++
		}
	}

	// Verify session_token_index resolves exact (session_id, created_at) and prunes to single partition p2027_01.
	sid, idxCreatedAt, kind, _, found, err := sessRepo.LookupTokenIndex(ctx, targetAccessHash)
	if err != nil || !found || sid != targetSessID || kind != "access" {
		t.Fatalf("LookupTokenIndex failed: sid=%s kind=%s found=%v err=%v", sid, kind, found, err)
	}
	sessGot, err := sessRepo.GetByIDPartitioned(ctx, sid, idxCreatedAt)
	if err != nil || sessGot == nil || sessGot.ID != targetSessID {
		t.Fatalf("GetByIDPartitioned failed: sess=%+v err=%v", sessGot, err)
	}

	pointQuery := fmt.Sprintf(
		`SELECT id FROM user_sessions WHERE id = '%s' AND created_at = '%s' AND is_revoked = 0`,
		targetSessID, targetCreatedAt.UTC().Format("2006-01-02 15:04:05.000000"),
	)
	pPoint := explainPartitions(t, ctx, db, pointQuery)
	if pPoint != "p2027_01" {
		t.Fatalf("expected point lookup partition p2027_01, got %q", pPoint)
	}

	pRangeSess := explainPartitions(t, ctx, db,
		`SELECT COUNT(*) FROM user_sessions WHERE created_at >= '2027-01-01 00:00:00' AND created_at < '2027-02-01 00:00:00'`)
	if pRangeSess != "p2027_01" {
		t.Fatalf("expected user_sessions range pruning partition p2027_01, got %q", pRangeSess)
	}

	pRangeAudit := explainPartitions(t, ctx, db,
		`SELECT COUNT(*) FROM audit_logs WHERE created_at >= '2026-12-01 00:00:00' AND created_at < '2027-01-01 00:00:00'`)
	if pRangeAudit != "p2026_12" {
		t.Fatalf("expected audit_logs range pruning partition p2026_12, got %q", pRangeAudit)
	}
}

func ensureTestPermissions(t *testing.T, ctx context.Context, db *sql.DB, codes []string) {
	t.Helper()
	for _, code := range codes {
		parts := strings.Split(code, ":")
		res := parts[0] + ":" + parts[1]
		act := parts[2]
		h := sha256Hex(code)
		id := fmt.Sprintf("%s-%s-7%s-8%s-%s", h[0:8], h[8:12], h[12:15], h[15:18], h[18:30])
		if _, err := db.ExecContext(ctx, `
			INSERT IGNORE INTO permissions (id, code, resource, action, description)
			VALUES (?, ?, ?, ?, ?)
		`, id, code, res, act, "Synthetic perm "+code); err != nil {
			t.Fatalf("ensure permission %s: %v", code, err)
		}
	}
}

func attachRolePermissions(t *testing.T, ctx context.Context, db *sql.DB, roleID string, codes []string) {
	t.Helper()
	for _, code := range codes {
		var permID string
		if err := db.QueryRowContext(ctx, `SELECT id FROM permissions WHERE code = ? LIMIT 1`, code).Scan(&permID); err != nil {
			t.Fatalf("lookup perm %s: %v", code, err)
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO role_permissions (role_id, permission_id, assigned_at)
			VALUES (?, ?, UTC_TIMESTAMP(6))
			ON DUPLICATE KEY UPDATE assigned_at = UTC_TIMESTAMP(6)
		`, roleID, permID); err != nil {
			t.Fatalf("attach perm %s to %s: %v", code, roleID, err)
		}
	}
}

func TestRoleRollbackAtomicityMySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "71111111-1111-7111-8111-000000000001"
	usrAdmin := "72222222-2222-7222-8222-000000000001"
	usrTarget := "72222222-2222-7222-8222-000000000002"
	memAdmin := "73333333-3333-7333-8333-000000000001"
	memTarget := "73333333-3333-7333-8333-000000000002"
	roleAdmin := "74444444-4444-7444-8444-000000000001"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (?, ?)`, memAdmin, memTarget)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE tenant_id = ?)`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id IN (?, ?)`, memAdmin, memTarget)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?)`, usrAdmin, usrTarget)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenID)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, 'rb-tenant', 'Rollback Tenant', 'active', 'ap-southeast-1', '{}')`, tenID); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ id, name string }{{usrAdmin, "rb_admin"}, {usrTarget, "rb_target"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'kms://rb')`,
			u.id, tenID, u.name, u.name, sha256Hex(u.name+"@rb.test")); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, uid string }{{memAdmin, usrAdmin}, {memTarget, usrTarget}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, m.id, tenID, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, 'rb_admin_role', 'Admin', 'Admin', 0)`, roleAdmin, tenID); err != nil {
		t.Fatal(err)
	}
	ensureTestPermissions(t, ctx, db, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read", "audit:report:export"})
	attachRolePermissions(t, ctx, db, roleAdmin, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read", "audit:report:export"})
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, created_at) VALUES (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6))`,
		"75555555-5555-7555-8555-000000000001", memAdmin, roleAdmin, usrAdmin); err != nil {
		t.Fatal(err)
	}

	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	roleRepo := NewRoleRepository(db)
	permRepo := NewPermissionRepository(db)
	uc := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:     roleRepo,
		PermRepo:     permRepo,
		AuthZRepo:    NewAuthZRepository(db),
		UoW:          NewUnitOfWork(db),
		SessionStore: sessStore,
		AuthZCache:   authzCache,
	})
	actCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{UserID: usrAdmin, TenantID: tenID})

	// 1. Create with unknown perm rolls back cleanly (zero rows created)
	if _, err := uc.CreateRole(actCtx, domain.Role{Name: "rb_fail", Permissions: []string{"bad:perm:code"}}); !errors.Is(err, errs.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest, got %v", err)
	}
	var cnt int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE tenant_id = ? AND name = 'rb_fail'`, tenID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected rolled back role row count 0, got %d", cnt)
	}

	// 2. Valid CreateRole -> role exists with perm
	created, err := uc.CreateRole(actCtx, domain.Role{Name: "rb_auditor", DisplayName: "RB Auditor", Permissions: []string{"audit:log:read"}})
	if err != nil {
		t.Fatalf("CreateRole failed: %v", err)
	}

	// 3. Failed UpdateRole rolls back display_name, role_version, role_permissions, AND tenant_authz_version
	if _, err := uc.UpdateRole(actCtx, created.ID, domain.Role{
		DisplayName: "SHOULD_ROLLBACK",
		Permissions: []string{"audit:log:read", "invalid:perm:x"},
	}, true); !errors.Is(err, errs.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest on invalid perm update, got %v", err)
	}
	var dName string
	var rVer, tVer int64
	_ = db.QueryRowContext(ctx, `SELECT display_name, role_version FROM roles WHERE id = ?`, created.ID).Scan(&dName, &rVer)
	_ = db.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenID).Scan(&tVer)
	if dName != "RB Auditor" || rVer != 1 || tVer != 1 {
		t.Fatalf("expected full rollback (displayName='RB Auditor', rVer=1, tVer=1), got %q r=%d t=%d", dName, rVer, tVer)
	}

	// 4. Atomic UpdateRole -> bumps role_version=2, tenant_authz_version=2 & writes Redis monotonically
	if _, err := uc.UpdateRole(actCtx, created.ID, domain.Role{
		DisplayName: "RB Lead",
		Permissions: []string{"audit:log:read", "audit:report:export"},
	}, true); err != nil {
		t.Fatalf("UpdateRole failed: %v", err)
	}
	_ = db.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenID).Scan(&tVer)
	rtVer, _, _, _ := sessStore.GetEpochVersions(ctx, tenID, "", nil)
	if tVer != 2 || rtVer != 2 {
		t.Fatalf("expected MySQL & Redis tenant epoch 2 after UpdateRole, got mysql=%d redis=%d", tVer, rtVer)
	}

	// 5. AssignRole + RemoveRole bump membership authz_version & update Redis
	if err := uc.AssignRole(actCtx, usrTarget, created.ID, ""); err != nil {
		t.Fatalf("AssignRole failed: %v", err)
	}
	if err := uc.RemoveRole(actCtx, usrTarget, created.ID, ""); err != nil {
		t.Fatalf("RemoveRole failed: %v", err)
	}
	var mVer int64
	_ = db.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ?`, memTarget).Scan(&mVer)
	_, rmVer, _, _ := sessStore.GetEpochVersions(ctx, tenID, tenID+":"+usrTarget, nil)
	if mVer != 3 || rmVer != 3 {
		t.Fatalf("expected member epoch 3 after Assign+Remove, got mysql=%d redis=%d", mVer, rmVer)
	}

	// 6. DeleteRole bumps tenant epoch atomically
	if err := uc.DeleteRole(actCtx, created.ID); err != nil {
		t.Fatalf("DeleteRole failed: %v", err)
	}
	_ = db.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenID).Scan(&tVer)
	rtVer, _, _, _ = sessStore.GetEpochVersions(ctx, tenID, "", nil)
	if tVer != 3 || rtVer != 3 {
		t.Fatalf("expected tenant epoch 3 after DeleteRole, got mysql=%d redis=%d", tVer, rtVer)
	}
}

func TestRoleDelegationAndPlatformIsolationMySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenA := "81111111-1111-7111-8111-000000000001"
	tenB := "81111111-1111-7111-8111-000000000002"
	usrTenAdmin := "82222222-2222-7222-8222-000000000001"
	usrPlatform := "82222222-2222-7222-8222-000000000002"
	usrTargetA := "82222222-2222-7222-8222-000000000003"
	usrTargetB := "82222222-2222-7222-8222-000000000004"
	memTenAdmin := "83333333-3333-7333-8333-000000000001"
	memPlatform := "83333333-3333-7333-8333-000000000002"
	memTargetA := "83333333-3333-7333-8333-000000000003"
	memTargetB := "83333333-3333-7333-8333-000000000004"
	roleTenAdmin := "84444444-4444-7444-8444-000000000001"
	rolePlatAdmin := "84444444-4444-7444-8444-000000000002"
	rolePreExport := "84444444-4444-7444-8444-000000000003"
	rolePrePlat := "84444444-4444-7444-8444-000000000004"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (?, ?, ?, ?)`, memTenAdmin, memPlatform, memTargetA, memTargetB)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE tenant_id IN (?, ?))`, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id IN (?, ?)`, tenA, tenB)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id IN (?, ?, ?, ?)`, memTenAdmin, memPlatform, memTargetA, memTargetB)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id IN (?, ?, ?, ?)`, usrTenAdmin, usrPlatform, usrTargetA, usrTargetB)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id IN (?, ?)`, tenA, tenB)
	}
	cleanup()
	t.Cleanup(cleanup)

	for _, tnt := range []struct{ id, slug string }{{tenA, "del-ten-a"}, {tenB, "del-ten-b"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, ?, ?, 'active', 'ap-southeast-1', '{}')`, tnt.id, tnt.slug, tnt.slug); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []struct{ id, tid, name string }{
		{usrTenAdmin, tenA, "del_ten_admin"},
		{usrPlatform, tenA, "del_plat_admin"},
		{usrTargetA, tenA, "del_target_a"},
		{usrTargetB, tenB, "del_target_b"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'kms://del')`,
			u.id, u.tid, u.name, u.name, sha256Hex(u.name+"@del.test")); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, tid, uid string }{
		{memTenAdmin, tenA, usrTenAdmin},
		{memPlatform, tenA, usrPlatform},
		{memTargetA, tenA, usrTargetA},
		{memTargetB, tenB, usrTargetB},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, m.id, m.tid, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ id, name string }{
		{roleTenAdmin, "del_ten_admin_role"},
		{rolePlatAdmin, "del_plat_admin_role"},
		{rolePreExport, "del_pre_export"},
		{rolePrePlat, "del_pre_plat"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, ?, ?, ?, 0)`,
			r.id, tenA, r.name, r.name, r.name); err != nil {
			t.Fatal(err)
		}
	}
	ensureTestPermissions(t, ctx, db, []string{
		"rbac:role:read", "rbac:role:manage", "rbac:role:assign",
		"audit:log:read", "audit:report:export",
		"tenant:killswitch:execute", "iam:service_client:manage", "platform:breakglass:execute",
	})
	attachRolePermissions(t, ctx, db, roleTenAdmin, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, rolePlatAdmin, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "tenant:killswitch:execute", "iam:service_client:manage"})
	attachRolePermissions(t, ctx, db, rolePreExport, []string{"audit:log:read", "audit:report:export"})
	attachRolePermissions(t, ctx, db, rolePrePlat, []string{"iam:service_client:manage"})

	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, created_at) VALUES (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6)), (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6))`,
		"85555555-5555-7555-8555-000000000001", memTenAdmin, roleTenAdmin, usrTenAdmin,
		"85555555-5555-7555-8555-000000000002", memPlatform, rolePlatAdmin, usrPlatform); err != nil {
		t.Fatal(err)
	}

	uc := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:  NewRoleRepository(db),
		PermRepo:  NewPermissionRepository(db),
		AuthZRepo: NewAuthZRepository(db),
		UoW:       NewUnitOfWork(db),
	})
	ctxTenAdmin := ctxutil.WithActor(ctx, ctxutil.ActorContext{UserID: usrTenAdmin, TenantID: tenA})
	ctxPlatAdmin := ctxutil.WithActor(ctx, ctxutil.ActorContext{UserID: usrPlatform, TenantID: tenA})

	// Tenant admin can create role with held non-platform perm, rejected on unheld/platform/unknown perms
	if _, err := uc.CreateRole(ctxTenAdmin, domain.Role{Name: "unheld_esc", Permissions: []string{"audit:report:export"}}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden delegating unheld perm, got %v", err)
	}
	for _, platCode := range []string{"tenant:killswitch:execute", "iam:service_client:manage", "platform:breakglass:execute"} {
		if _, err := uc.CreateRole(ctxTenAdmin, domain.Role{Name: "plat_" + platCode, Permissions: []string{platCode}}); !errors.Is(err, errs.ErrForbidden) {
			t.Fatalf("expected ErrForbidden for tenant admin delegating platform perm %s, got %v", platCode, err)
		}
	}
	if _, err := uc.CreateRole(ctxTenAdmin, domain.Role{Name: "unknown_cat", Permissions: []string{"does:not:exist"}}); !errors.Is(err, errs.ErrBadRequest) {
		t.Fatalf("expected ErrBadRequest for unknown catalog perm, got %v", err)
	}
	if err := uc.AssignRole(ctxTenAdmin, usrTargetA, rolePreExport, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden assigning role with unheld perm, got %v", err)
	}
	if err := uc.AssignRole(ctxTenAdmin, usrTargetA, rolePrePlat, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden assigning role with platform perm, got %v", err)
	}

	// ListPermissions hides platform perms from regular tenant admin, exposes them to platform authority
	tenPerms, err := uc.ListPermissions(ctxTenAdmin)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range tenPerms {
		if domain.IsPlatformPermission(p.Code) {
			t.Fatalf("platform permission %s exposed to regular tenant admin", p.Code)
		}
	}
	platPerms, err := uc.ListPermissions(ctxPlatAdmin)
	if err != nil {
		t.Fatal(err)
	}
	sawPlat := false
	for _, p := range platPerms {
		if p.Code == "tenant:killswitch:execute" {
			sawPlat = true
		}
	}
	if !sawPlat {
		t.Fatal("expected platform super-admin to see platform permissions in catalog")
	}

	// Platform authority CAN assign platform role in same tenant, STILL blocked cross-tenant
	if err := uc.AssignRole(ctxPlatAdmin, usrTargetA, rolePrePlat, ""); err != nil {
		t.Fatalf("platform admin same-tenant assign failed: %v", err)
	}
	if err := uc.AssignRole(ctxPlatAdmin, memTargetB, rolePrePlat, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-tenant assign even for platform admin, got %v", err)
	}
}

func TestRoleParallelMutationsAndMidMutationRevocationMySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "91111111-1111-7111-8111-000000000001"
	usrAdmin := "92222222-2222-7222-8222-000000000001"
	usrMid := "92222222-2222-7222-8222-000000000002"
	memAdmin := "93333333-3333-7333-8333-000000000001"
	memMid := "93333333-3333-7333-8333-000000000002"
	roleAdmin := "94444444-4444-7444-8444-000000000001"
	roleWorker := "94444444-4444-7444-8444-000000000002"
	roleTarget := "94444444-4444-7444-8444-000000000003"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id IN (SELECT id FROM tenant_memberships WHERE tenant_id = ?)`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE tenant_id = ?)`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE default_tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenID)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, 'par-tenant', 'Parallel Tenant', 'active', 'ap-southeast-1', '{}')`, tenID); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ id, name string }{{usrAdmin, "par_admin"}, {usrMid, "par_mid"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'kms://par')`,
			u.id, tenID, u.name, u.name, sha256Hex(u.name+"@par.test")); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct{ id, uid string }{{memAdmin, usrAdmin}, {memMid, usrMid}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, m.id, tenID, m.uid); err != nil {
			t.Fatal(err)
		}
	}
	targetUsers := make([]string, 6)
	targetMems := make([]string, 6)
	for i := 0; i < 6; i++ {
		uid := fmt.Sprintf("92222222-2222-7222-8222-%012d", 10+i)
		mid := fmt.Sprintf("93333333-3333-7333-8333-%012d", 10+i)
		uname := fmt.Sprintf("par_t_%d", i)
		targetUsers[i], targetMems[i] = uid, mid
		if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, ?, ?, ?, 'enc', 'workforce', 'Active', 'kms://par')`,
			uid, tenID, uname, uname, sha256Hex(uname+"@par.test")); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, mid, tenID, uid); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ id, name string }{{roleAdmin, "par_admin_role"}, {roleWorker, "par_worker_role"}, {roleTarget, "par_target_role"}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, ?, ?, 'par', 0)`, r.id, tenID, r.name, r.name); err != nil {
			t.Fatal(err)
		}
	}
	ensureTestPermissions(t, ctx, db, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleAdmin, []string{"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleWorker, []string{"rbac:role:assign", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleTarget, []string{"audit:log:read"})
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, created_at) VALUES (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6)), (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6))`,
		"95555555-5555-7555-8555-000000000001", memAdmin, roleAdmin, usrAdmin,
		"95555555-5555-7555-8555-000000000002", memMid, roleWorker, usrAdmin); err != nil {
		t.Fatal(err)
	}

	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	uc := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:     NewRoleRepository(db),
		PermRepo:     NewPermissionRepository(db),
		AuthZRepo:    NewAuthZRepository(db),
		UoW:          NewUnitOfWork(db),
		SessionStore: sessStore,
		AuthZCache:   authzCache,
	})
	actCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{UserID: usrAdmin, TenantID: tenID})

	// A. Parallel UpdateRole + AssignRole without deadlocks and with monotonic Redis convergence
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, uErr := uc.UpdateRole(actCtx, roleTarget, domain.Role{DisplayName: fmt.Sprintf("Target %d", idx)}, false)
			errCh <- uErr
		}(i)
	}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errCh <- uc.AssignRole(actCtx, targetUsers[idx], roleTarget, "")
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("parallel mutation error: %v", err)
		}
	}
	var dbTenantVer int64
	_ = db.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenID).Scan(&dbTenantVer)
	rtVer, _, _, _ := sessStore.GetEpochVersions(ctx, tenID, "", nil)
	if dbTenantVer != 5 || rtVer != 5 {
		t.Fatalf("expected converged monotonic tenant epoch 5 across MySQL & Redis, got mysql=%d redis=%d", dbTenantVer, rtVer)
	}

	// B. Mid-mutation revocation: concurrent tx holds lock on memMid, revokes roleWorker, bumps authz_version, commits;
	// uc.AssignRole started with v1 waits on row lock inside tx, observes revocation, and fails with ErrForbidden!
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	var locked string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tenant_memberships WHERE id = ? FOR UPDATE`, memMid).Scan(&locked); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ? AND role_id = ?`, memMid, roleWorker); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ?`, memMid); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	midCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{
		UserID:             usrMid,
		TenantID:           tenID,
		AuthZTenantVersion: dbTenantVer,
		AuthZMemberVersion: 1,
	})
	assignDone := make(chan error, 1)
	go func() {
		assignDone <- uc.AssignRole(midCtx, targetUsers[0], roleAdmin, "")
	}()
	time.Sleep(40 * time.Millisecond)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if aErr := <-assignDone; !errors.Is(aErr, errs.ErrForbidden) {
		t.Fatalf("expected mid-mutation AssignRole to fail with ErrForbidden after concurrent revocation, got %v", aErr)
	}
	var adminAssignCnt int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE membership_id = ? AND role_id = ?`, targetMems[0], roleAdmin).Scan(&adminAssignCnt)
	if adminAssignCnt != 0 {
		t.Fatalf("expected zero user_roles created by revoked actor, got %d", adminAssignCnt)
	}
}

func TestRevocationWithStaleCacheAndRedisFailureMySQL(t *testing.T) {
	db := openTestMySQL(t)
	ctx := context.Background()

	tenID := "a1111111-1111-7111-8111-000000000001"
	usrOp := "a2222222-2222-7222-8222-000000000001"
	memOp := "a3333333-3333-7333-8333-000000000001"
	roleOp := "a4444444-4444-7444-8444-000000000001"

	cleanup := func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ?`, memOp)
		_, _ = db.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = ?`, roleOp)
		_, _ = db.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, roleOp)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_policies WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM service_clients WHERE tenant_id = ?`, tenID)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_memberships WHERE id = ?`, memOp)
		_, _ = db.ExecContext(ctx, `DELETE FROM iam_users WHERE id = ?`, usrOp)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, tenID)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, slug, name, status, data_region, security_policy) VALUES (?, 'stale-ten', 'Stale Tenant', 'active', 'ap-southeast-1', '{}')`, tenID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO iam_users (id, default_tenant_id, name, username, email_blind_idx, email_enc, user_type, status, user_dek_kms_ref) VALUES (?, ?, 'stale_op', 'stale_op', ?, 'enc', 'workforce', 'Active', 'kms://stale')`,
		usrOp, tenID, sha256Hex("stale_op@example.test")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status) VALUES (?, ?, ?, 1, 'active')`, memOp, tenID, usrOp); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, name, display_name, description, is_system) VALUES (?, ?, 'stale_op_role', 'Op', 'Op', 0)`, roleOp, tenID); err != nil {
		t.Fatal(err)
	}
	ensureTestPermissions(t, ctx, db, []string{"rbac:role:manage", "authz:policy:manage", "iam:service_client:manage", "audit:log:read"})
	attachRolePermissions(t, ctx, db, roleOp, []string{"rbac:role:manage", "authz:policy:manage", "iam:service_client:manage", "audit:log:read"})
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, created_at) VALUES (?, ?, ?, 'direct', ?, UTC_TIMESTAMP(6))`,
		"a5555555-5555-7555-8555-000000000001", memOp, roleOp, usrOp); err != nil {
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
	uow := NewUnitOfWork(db)
	authZUC := usecases.NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)

	// Warm Redis cache at v(1,1) while role is active
	if ok, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tenID, UserID: usrOp, Action: "rbac:role:manage"}); err != nil || !ok {
		t.Fatalf("warm check failed: ok=%v err=%v", ok, err)
	}

	// Revoke in MySQL Primary WITHOUT invalidating stale Redis cache/epochs
	if _, err := db.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ?`, memOp); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ?`, memOp); err != nil {
		t.Fatal(err)
	}

	// 1. Sensitive checks on RBAC, Policy, and ServiceClient hit Primary & reject immediately despite stale v(1,1) cache
	roleUC := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo: NewRoleRepository(db), PermRepo: NewPermissionRepository(db), AuthZRepo: authZRepo, UoW: uow,
	})
	polUC := usecases.NewPolicyUsecaseWithDeps(NewPolicyRepository(db), NewUserRepository(db), authZRepo, uow, nil)
	actCtx := ctxutil.WithActor(ctx, ctxutil.ActorContext{UserID: usrOp, TenantID: tenID, AuthZTenantVersion: 1, AuthZMemberVersion: 1})

	if _, err := roleUC.CreateRole(actCtx, domain.Role{Name: "blocked_role", Permissions: []string{"audit:log:read"}}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on CreateRole with stale cache, got %v", err)
	}
	if _, err := polUC.CreatePolicy(actCtx, domain.Policy{Name: "blocked_pol", ResourcePattern: "r", ActionPattern: "a"}); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on CreatePolicy with stale cache, got %v", err)
	}
	if allowed, _, _, err := authZUC.CheckPermissionAuthoritative(ctx, domain.AuthZRequest{TenantID: tenID, UserID: usrOp, Action: "iam:service_client:manage"}); err != nil || allowed {
		t.Fatalf("expected authoritative deny for service_client:manage, got allowed=%v err=%v", allowed, err)
	}

	// 2. Missing epoch in Redis (FlushAll) + Redis total failure -> Primary fallback sees revocation
	mrSess.FlushAll()
	if allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tenID, UserID: usrOp, Action: "rbac:role:manage"}); err != nil || allowed {
		t.Fatalf("expected Primary fallback denial on missing epoch, got allowed=%v err=%v", allowed, err)
	}

	mrSess.Close()
	mrAuthZ.Close()
	if allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{TenantID: tenID, UserID: usrOp, Action: "rbac:role:manage"}); err != nil || allowed {
		t.Fatalf("expected Primary fallback denial when Redis down, got allowed=%v err=%v", allowed, err)
	}

	// 3. When MySQL Primary is also closed -> sensitive check fails closed with ErrServiceUnavailable (503)
	_ = db.Close()
	if _, _, _, err := authZUC.CheckPermissionAuthoritative(ctx, domain.AuthZRequest{TenantID: tenID, UserID: usrOp, Action: "rbac:role:manage"}); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable when Primary unavailable, got %v", err)
	}
}

