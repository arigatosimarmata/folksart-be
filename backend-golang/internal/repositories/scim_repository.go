package repositories

import (
	"context"
	"database/sql"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlSCIMRepository struct {
	db *sql.DB
}

func NewSCIMRepository(db *sql.DB) domain.SCIMRepository {
	return &mysqlSCIMRepository{db: db}
}

func (r *mysqlSCIMRepository) ListWorkforceUsersInTenant(ctx context.Context, tenantID string, limit, offset int) ([]domain.IAMUser, int, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var total int
	exec := getTxOrDB(ctx, r.db)
	if err := exec.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.user_type = 'workforce'
	`, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := exec.QueryContext(ctx, `
		SELECT u.id, u.name, u.username, u.email_enc, u.user_dek_kms_ref, u.status, tm.status, tm.department, u.created_at, u.updated_at
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.user_type = 'workforce'
		ORDER BY u.created_at DESC LIMIT ? OFFSET ?
	`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]domain.IAMUser, 0)
	for rows.Next() {
		var u domain.IAMUser
		var mStatus string
		if err := rows.Scan(&u.ID, &u.Name, &u.Username, &u.EmailEnc, &u.UserDEKKMSRef, &u.Status, &mStatus, &u.Department, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, 0, err
		}
		u.TenantID = tenantID
		u.DefaultTenantID = tenantID
		u.UserType = "workforce"
		if mStatus != "active" {
			u.Status = "Deactivated"
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func (r *mysqlSCIMRepository) GetWorkforceUserInTenant(ctx context.Context, tenantID, userID string) (*domain.IAMUser, *domain.TenantMembership, error) {
	exec := getTxOrDB(ctx, r.db)
	var u domain.IAMUser
	var m domain.TenantMembership
	err := exec.QueryRowContext(ctx, `
		SELECT u.id, u.default_tenant_id, u.name, u.username, u.email_enc, u.user_dek_kms_ref,
		       u.status, u.kyc_status, u.risk_score, u.mfa_enabled, u.is_verified, u.user_type,
		       u.created_at, u.updated_at,
		       tm.id, tm.tenant_id, tm.user_id, tm.authz_version, tm.status, tm.department
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.id = ?
		LIMIT 1
	`, tenantID, userID).Scan(
		&u.ID, &u.DefaultTenantID, &u.Name, &u.Username, &u.EmailEnc, &u.UserDEKKMSRef,
		&u.Status, &u.KYCStatus, &u.RiskScore, &u.MFAEnabled, &u.IsVerified, &u.UserType,
		&u.CreatedAt, &u.UpdatedAt,
		&m.ID, &m.TenantID, &m.UserID, &m.AuthZVersion, &m.Status, &m.Department,
	)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	u.TenantID = tenantID
	u.Department = m.Department
	return &u, &m, nil
}

func (r *mysqlSCIMRepository) DeleteSCIMRolesForMembership(ctx context.Context, membershipID string, offboardAll bool) error {
	log.Printf("[ALERT QUERY] DELETE user_roles membership=%s offboardAll=%t", membershipID, offboardAll)
	exec := getTxOrDB(ctx, r.db)
	if offboardAll {
		_, err := exec.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ?`, membershipID)
		return err
	}
	_, err := exec.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ? AND source = 'scim'`, membershipID)
	return err
}
