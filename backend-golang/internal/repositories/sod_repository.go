package repositories

import (
	"context"
	"database/sql"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlSoDRepository struct {
	db *sql.DB
}

func NewSoDRepository(db *sql.DB) domain.SoDRepository {
	return &mysqlSoDRepository{db: db}
}

func (r *mysqlSoDRepository) ListInTenant(ctx context.Context, tenantID string) ([]domain.SoDRule, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, tenant_id, rule_code, role_a_id, role_b_id, enforcement_mode, reason, is_active, created_at
		FROM sod_rules WHERE tenant_id = ? ORDER BY rule_code ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.SoDRule, 0)
	for rows.Next() {
		var s domain.SoDRule
		if err := rows.Scan(&s.ID, &s.TenantID, &s.RuleCode, &s.RoleAID, &s.RoleBID, &s.EnforcementMode, &s.Reason, &s.IsActive, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *mysqlSoDRepository) GetByIDInTenant(ctx context.Context, tenantID, id string) (*domain.SoDRule, error) {
	var s domain.SoDRule
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, rule_code, role_a_id, role_b_id, enforcement_mode, reason, is_active, created_at
		FROM sod_rules WHERE tenant_id = ? AND id = ? LIMIT 1
	`, tenantID, id).Scan(&s.ID, &s.TenantID, &s.RuleCode, &s.RoleAID, &s.RoleBID, &s.EnforcementMode, &s.Reason, &s.IsActive, &s.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &s, err
}

func (r *mysqlSoDRepository) Store(ctx context.Context, rule *domain.SoDRule) error {
	log.Printf("[ALERT QUERY] INSERT into sod_rules tenant=%s code=%s", rule.TenantID, rule.RuleCode)
	a, b := rule.RoleAID, rule.RoleBID
	if a > b {
		a, b = b, a
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO sod_rules (id, tenant_id, rule_code, role_a_id, role_b_id, enforcement_mode, reason, is_active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rule.ID, rule.TenantID, rule.RuleCode, a, b, rule.EnforcementMode, rule.Reason, rule.IsActive, rule.CreatedAt.UTC())
	if err != nil {
		return wrapDuplicateEntry(err, "SoD rule already exists for this role pair in tenant", "failed to store SoD rule")
	}
	return nil
}

func (r *mysqlSoDRepository) Update(ctx context.Context, rule *domain.SoDRule) error {
	log.Printf("[ALERT QUERY] UPDATE sod_rules id=%s tenant=%s", rule.ID, rule.TenantID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE sod_rules SET enforcement_mode = ?, reason = ?, is_active = ? WHERE id = ? AND tenant_id = ?
	`, rule.EnforcementMode, rule.Reason, rule.IsActive, rule.ID, rule.TenantID)
	return err
}

func (r *mysqlSoDRepository) Delete(ctx context.Context, tenantID, id string) error {
	log.Printf("[ALERT QUERY] DELETE sod_rules id=%s tenant=%s", id, tenantID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `DELETE FROM sod_rules WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}

func (r *mysqlSoDRepository) ListActiveRoleIDsForMembership(ctx context.Context, membershipID string) ([]string, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT role_id FROM user_roles
		WHERE membership_id = ? AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP(6))
	`, membershipID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var rid string
		if err := rows.Scan(&rid); err != nil {
			return nil, err
		}
		out = append(out, rid)
	}
	return out, rows.Err()
}
