package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const policyColumns = "id, name, description, effect, resource_pattern, action_pattern, cel_expression, enforcement_mode, priority, is_active, tenant_id, created_at, updated_at"

type mysqlPolicyRepository struct {
	db *sql.DB
}

// NewPolicyRepository initializes a MySQL-backed PolicyRepository
func NewPolicyRepository(db *sql.DB) domain.PolicyRepository {
	return &mysqlPolicyRepository{db: db}
}

func (r *mysqlPolicyRepository) GetByID(ctx context.Context, id string) (*domain.Policy, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_policies WHERE id = ?", policyColumns)
	var p domain.Policy
	var desc, cel, mode, tenant sql.NullString

	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, id).Scan(
		&p.ID, &p.Name, &desc, &p.Effect, &p.ResourcePattern,
		&p.ActionPattern, &cel, &mode, &p.Priority, &p.IsActive,
		&tenant, &p.CreatedAt, &p.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get policy: %w", err)
	}

	p.Description = desc.String
	p.CELExpression = cel.String
	p.EnforcementMode = mode.String
	if p.EnforcementMode == "" {
		p.EnforcementMode = "dry_run"
	}
	p.TenantID = tenant.String
	return &p, nil
}

func (r *mysqlPolicyRepository) List(ctx context.Context, tenantID string, activeOnly bool) ([]domain.Policy, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_policies WHERE (1 = 1)", policyColumns)
	var args []any

	if tenantID == "default" {
		query += " AND tenant_id = 'default'"
	} else if tenantID != "" {
		query += " AND tenant_id = ?"
		args = append(args, tenantID)
	}
	if activeOnly {
		query += " AND is_active = TRUE"
	}
	query += " ORDER BY priority DESC, created_at DESC"

	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list policies: %w", err)
	}
	defer rows.Close()

	policies := make([]domain.Policy, 0)
	for rows.Next() {
		var p domain.Policy
		var desc, cel, mode, tenant sql.NullString

		err := rows.Scan(
			&p.ID, &p.Name, &desc, &p.Effect, &p.ResourcePattern,
			&p.ActionPattern, &cel, &mode, &p.Priority, &p.IsActive,
			&tenant, &p.CreatedAt, &p.UpdatedAt,
		)
		if err == nil {
			p.Description = desc.String
			p.CELExpression = cel.String
			p.EnforcementMode = mode.String
			if p.EnforcementMode == "" {
				p.EnforcementMode = "dry_run"
			}
			p.TenantID = tenant.String
			policies = append(policies, p)
		}
	}
	return policies, rows.Err()
}

func (r *mysqlPolicyRepository) Store(ctx context.Context, p *domain.Policy) error {
	log.Printf("[ALERT QUERY] INSERT into iam_policies for policy: %s (ID: %s)", p.Name, p.ID)
	mode := p.EnforcementMode
	if mode == "" {
		mode = "dry_run"
	}
	query := `INSERT INTO iam_policies (id, name, description, effect, resource_pattern, action_pattern, cel_expression, enforcement_mode, priority, is_active, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		p.ID, p.Name, p.Description, p.Effect, p.ResourcePattern,
		p.ActionPattern, p.CELExpression, mode, p.Priority, p.IsActive,
		p.TenantID, p.CreatedAt,
	)
	if err != nil {
		return wrapDuplicateEntry(err, "policy name already exists in tenant", "failed to store policy")
	}
	return nil
}

func (r *mysqlPolicyRepository) Update(ctx context.Context, p *domain.Policy) error {
	log.Printf("[ALERT QUERY] UPDATE iam_policies for policy ID: %s", p.ID)
	mode := p.EnforcementMode
	if mode == "" {
		mode = "dry_run"
	}
	executor := getTxOrDB(ctx, r.db)
	if p.TenantID != "" {
		query := `UPDATE iam_policies SET name = ?, description = ?, effect = ?, resource_pattern = ?, action_pattern = ?, cel_expression = ?, enforcement_mode = ?, priority = ?, is_active = ? WHERE id = ? AND tenant_id = ?`
		if _, err := executor.ExecContext(ctx, query,
			p.Name, p.Description, p.Effect, p.ResourcePattern,
			p.ActionPattern, p.CELExpression, mode, p.Priority, p.IsActive,
			p.ID, p.TenantID,
		); err != nil {
			return wrapDuplicateEntry(err, "policy name already exists in tenant", "failed to update policy")
		}
		return nil
	}
	query := `UPDATE iam_policies SET name = ?, description = ?, effect = ?, resource_pattern = ?, action_pattern = ?, cel_expression = ?, enforcement_mode = ?, priority = ?, is_active = ?, tenant_id = ? WHERE id = ?`
	if _, err := executor.ExecContext(ctx, query,
		p.Name, p.Description, p.Effect, p.ResourcePattern,
		p.ActionPattern, p.CELExpression, mode, p.Priority, p.IsActive,
		p.TenantID, p.ID,
	); err != nil {
		return wrapDuplicateEntry(err, "policy name already exists in tenant", "failed to update policy")
	}
	return nil
}

func (r *mysqlPolicyRepository) Delete(ctx context.Context, id string) error {
	log.Printf("[ALERT QUERY] DELETE from iam_policies for policy ID: %s", id)
	query := `DELETE FROM iam_policies WHERE id = ?`

	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete policy: %w", err)
	}
	return nil
}
