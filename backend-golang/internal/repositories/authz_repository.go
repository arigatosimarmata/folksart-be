package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"time"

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
	var state domain.MemberAuthZState
	err := getTxOrDB(ctx, r.primaryDB).QueryRowContext(ctx, `
		SELECT tm.id, tm.tenant_id, tm.user_id, tm.authz_version, t.tenant_authz_version, t.status, tm.status
		FROM tenant_memberships tm
		INNER JOIN tenants t ON t.id = tm.tenant_id
		WHERE tm.tenant_id = ? AND tm.user_id = ?
	`, tenantID, userID).Scan(
		&state.MembershipID, &state.TenantID, &state.UserID,
		&state.MemberVersion, &state.TenantVersion, &state.TenantStatus, &state.MembershipStatus,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load member authz state: %w", err)
	}

	state.RoleVersions = make(map[string]int64)
	roleRows, err := getTxOrDB(ctx, r.primaryDB).QueryContext(ctx, `
		SELECT r.id, r.name, r.role_version, ur.expires_at
		FROM user_roles ur
		INNER JOIN roles r ON r.id = ur.role_id
		WHERE ur.membership_id = ?
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, state.MembershipID)
	if err != nil {
		return nil, fmt.Errorf("load member active roles: %w", err)
	}
	defer roleRows.Close()

	roleSeen := make(map[string]struct{})
	for roleRows.Next() {
		var rid, rname string
		var rver int64
		var exp sql.NullTime
		if err := roleRows.Scan(&rid, &rname, &rver, &exp); err != nil {
			continue
		}
		if _, exists := roleSeen[rid]; !exists {
			roleSeen[rid] = struct{}{}
			state.RoleIDs = append(state.RoleIDs, rid)
			state.RoleNames = append(state.RoleNames, rname)
			state.RoleVersions[rid] = rver
		}
		if exp.Valid {
			if state.NearestJITExpiry == nil || exp.Time.Before(*state.NearestJITExpiry) {
				t := exp.Time.UTC()
				state.NearestJITExpiry = &t
			}
		}
	}

	permRows, err := getTxOrDB(ctx, r.primaryDB).QueryContext(ctx, `
		SELECT DISTINCT p.code
		FROM user_roles ur
		INNER JOIN role_permissions rp ON rp.role_id = ur.role_id
		INNER JOIN permissions p ON p.id = rp.permission_id
		WHERE ur.membership_id = ?
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, state.MembershipID)
	if err != nil {
		return nil, fmt.Errorf("load member permissions: %w", err)
	}
	defer permRows.Close()

	for permRows.Next() {
		var code string
		if err := permRows.Scan(&code); err == nil {
			state.Permissions = append(state.Permissions, code)
		}
	}

	return &state, nil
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
