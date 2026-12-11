package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlAuthZRepository struct {
	primaryDB *sql.DB
}

func NewAuthZRepository(primaryDB *sql.DB) domain.AuthZRepository {
	return &mysqlAuthZRepository{primaryDB: primaryDB}
}

// LoadMemberAuthZStatePrimary always reads from MySQL Primary (Primary-on-Miss, ADR-004 / DEG-05)
// to prevent replication lag poisoning on role/policy revocations.
func (r *mysqlAuthZRepository) LoadMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string) (*domain.MemberAuthZState, error) {
	return r.loadMemberAuthZState(ctx, tenantID, userID, false, "", false)
}

// LockMemberAuthZStatePrimary reads and row-locks the actor's tenant/membership AuthZ state
// inside an active transaction to validate epoch versions and permissions mid-mutation.
func (r *mysqlAuthZRepository) LockMemberAuthZStatePrimary(ctx context.Context, tenantID, userID string, lockTenantForUpdate bool, targetMembershipID string) (*domain.MemberAuthZState, error) {
	return r.loadMemberAuthZState(ctx, tenantID, userID, lockTenantForUpdate, targetMembershipID, true)
}

func (r *mysqlAuthZRepository) ListAuthZEpochsPrimary(ctx context.Context) ([]domain.TenantEpochState, []domain.MemberEpochState, error) {
	exec := getTxOrDB(ctx, r.primaryDB)
	tRows, err := exec.QueryContext(ctx, `SELECT id, tenant_authz_version, status FROM tenants`)
	if err != nil {
		return nil, nil, fmt.Errorf("list tenant authz epochs: %w", err)
	}
	defer tRows.Close()

	var tenants []domain.TenantEpochState
	for tRows.Next() {
		var item domain.TenantEpochState
		if err := tRows.Scan(&item.TenantID, &item.TenantVersion, &item.Status); err != nil {
			return nil, nil, fmt.Errorf("scan tenant authz epoch: %w", err)
		}
		tenants = append(tenants, item)
	}
	if err := tRows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate tenant authz epochs: %w", err)
	}
	if err := tRows.Close(); err != nil {
		return nil, nil, fmt.Errorf("close tenant authz epochs: %w", err)
	}

	mRows, err := exec.QueryContext(ctx, `SELECT id, tenant_id, user_id, authz_version, status FROM tenant_memberships`)
	if err != nil {
		return nil, nil, fmt.Errorf("list member authz epochs: %w", err)
	}
	defer mRows.Close()

	var members []domain.MemberEpochState
	for mRows.Next() {
		var item domain.MemberEpochState
		if err := mRows.Scan(&item.MembershipID, &item.TenantID, &item.UserID, &item.MemberVersion, &item.Status); err != nil {
			return nil, nil, fmt.Errorf("scan member authz epoch: %w", err)
		}
		members = append(members, item)
	}
	if err := mRows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate member authz epochs: %w", err)
	}
	if err := mRows.Close(); err != nil {
		return nil, nil, fmt.Errorf("close member authz epochs: %w", err)
	}
	return tenants, members, nil
}

func (r *mysqlAuthZRepository) BumpTenantAuthZVersion(ctx context.Context, tenantID string) (int64, error) {
	log.Printf("[ALERT QUERY] UPDATE tenants tenant_authz_version for tenant: %s", tenantID)
	exec := getTxOrDB(ctx, r.primaryDB)
	res, err := exec.ExecContext(ctx, `UPDATE tenants SET tenant_authz_version = tenant_authz_version + 1 WHERE id = ?`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("bump tenant authz version: %w", err)
	}
	if aff, affErr := res.RowsAffected(); affErr == nil && aff == 0 {
		return 0, errs.ErrNotFound
	}
	var ver int64
	if err := exec.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenantID).Scan(&ver); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, errs.ErrNotFound
		}
		return 0, fmt.Errorf("read bumped tenant authz version: %w", err)
	}
	return ver, nil
}

func (r *mysqlAuthZRepository) loadMemberAuthZState(
	ctx context.Context,
	tenantID, userID string,
	lockTenantForUpdate bool,
	targetMembershipID string,
	withLocks bool,
) (*domain.MemberAuthZState, error) {
	exec := getTxOrDB(ctx, r.primaryDB)
	if withLocks {
		if err := lockTenantAndMemberships(ctx, exec, tenantID, userID, lockTenantForUpdate, targetMembershipID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
	}

	var state domain.MemberAuthZState
	err := exec.QueryRowContext(ctx, `
		SELECT tm.id, tm.tenant_id, tm.user_id, tm.authz_version, t.tenant_authz_version, t.status, tm.status
		FROM tenant_memberships tm
		INNER JOIN tenants t ON t.id = tm.tenant_id
		WHERE tm.tenant_id = ? AND tm.user_id = ?
	`, tenantID, userID).Scan(
		&state.MembershipID, &state.TenantID, &state.UserID,
		&state.MemberVersion, &state.TenantVersion, &state.TenantStatus, &state.MembershipStatus,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load member authz state: %w", err)
	}

	if err := loadActiveMemberRoles(ctx, exec, &state); err != nil {
		return nil, err
	}
	if err := loadActiveMemberPermissions(ctx, exec, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func lockTenantAndMemberships(
	ctx context.Context,
	exec queryExecutor,
	tenantID, userID string,
	lockTenantForUpdate bool,
	targetMembershipID string,
) error {
	tenantLockSQL := `SELECT id FROM tenants WHERE id = ? FOR SHARE`
	if lockTenantForUpdate {
		tenantLockSQL = `SELECT id FROM tenants WHERE id = ? FOR UPDATE`
	}
	var lockedTenantID string
	if err := exec.QueryRowContext(ctx, tenantLockSQL, tenantID).Scan(&lockedTenantID); err != nil {
		return err
	}

	var actorMemID string
	if err := exec.QueryRowContext(ctx, `SELECT id FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? LIMIT 1`, tenantID, userID).Scan(&actorMemID); err != nil {
		return err
	}

	target := strings.TrimSpace(targetMembershipID)
	ids := []string{actorMemID}
	if target != "" && target != actorMemID {
		ids = append(ids, target)
		sort.Strings(ids)
	}
	for _, memID := range ids {
		lockSQL := `SELECT id FROM tenant_memberships WHERE id = ? AND tenant_id = ? FOR SHARE`
		if memID == target {
			lockSQL = `SELECT id FROM tenant_memberships WHERE id = ? AND tenant_id = ? FOR UPDATE`
		}
		var lockedMem string
		if err := exec.QueryRowContext(ctx, lockSQL, memID, tenantID).Scan(&lockedMem); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("lock membership %s: %w", memID, err)
		}
	}
	return nil
}

func loadActiveMemberRoles(ctx context.Context, exec queryExecutor, state *domain.MemberAuthZState) error {
	state.RoleVersions = make(map[string]int64)
	roleRows, err := exec.QueryContext(ctx, `
		SELECT r.id, r.name, r.role_version, ur.expires_at
		FROM user_roles ur
		INNER JOIN roles r ON r.id = ur.role_id
		WHERE ur.membership_id = ?
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, state.MembershipID)
	if err != nil {
		return fmt.Errorf("load member active roles: %w", err)
	}
	defer roleRows.Close()

	roleSeen := make(map[string]struct{})
	for roleRows.Next() {
		var rid, rname string
		var rver int64
		var exp sql.NullTime
		if err := roleRows.Scan(&rid, &rname, &rver, &exp); err != nil {
			return fmt.Errorf("scan member active role: %w", err)
		}
		if _, exists := roleSeen[rid]; !exists {
			roleSeen[rid] = struct{}{}
			state.RoleIDs = append(state.RoleIDs, rid)
			state.RoleNames = append(state.RoleNames, rname)
			state.RoleVersions[rid] = rver
		}
		if exp.Valid && (state.NearestJITExpiry == nil || exp.Time.Before(*state.NearestJITExpiry)) {
			t := exp.Time.UTC()
			state.NearestJITExpiry = &t
		}
	}
	if err := roleRows.Err(); err != nil {
		return fmt.Errorf("iterate member active roles: %w", err)
	}
	return roleRows.Close()
}

func loadActiveMemberPermissions(ctx context.Context, exec queryExecutor, state *domain.MemberAuthZState) error {
	permRows, err := exec.QueryContext(ctx, `
		SELECT DISTINCT p.code
		FROM user_roles ur
		INNER JOIN role_permissions rp ON rp.role_id = ur.role_id
		INNER JOIN permissions p ON p.id = rp.permission_id
		WHERE ur.membership_id = ?
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, state.MembershipID)
	if err != nil {
		return fmt.Errorf("load member permissions: %w", err)
	}
	defer permRows.Close()

	for permRows.Next() {
		var code string
		if err := permRows.Scan(&code); err != nil {
			return fmt.Errorf("scan member permission: %w", err)
		}
		state.Permissions = append(state.Permissions, code)
	}
	if err := permRows.Err(); err != nil {
		return fmt.Errorf("iterate member permissions: %w", err)
	}
	return permRows.Close()
}

func (r *mysqlAuthZRepository) AssignRole(ctx context.Context, membershipID, roleID, source, assignedBy string, expiresAt *time.Time) error {
	id, _ := uuid.NewV7()
	if source == "" {
		source = "direct"
	}
	_, err := getTxOrDB(ctx, r.primaryDB).ExecContext(ctx, `
		INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE assigned_by = VALUES(assigned_by), expires_at = VALUES(expires_at)
	`, id.String(), membershipID, roleID, source, assignedBy, expiresAt)
	return err
}
