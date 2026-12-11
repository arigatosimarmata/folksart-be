package repositories

import (
	"context"
	"database/sql"
	"log"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlSupportRecoveryRepository struct {
	db *sql.DB
}

func NewSupportRecoveryRepository(db *sql.DB) domain.SupportRecoveryRepository {
	return &mysqlSupportRecoveryRepository{db: db}
}

func (r *mysqlSupportRecoveryRepository) ListInTenant(ctx context.Context, tenantID string) ([]domain.SupportRecoveryRequest, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, tenant_id, target_user_id, maker_admin_id, checker_admin_id, evidence_ref, reason, status, created_at, decided_at
		FROM support_recovery_requests WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 100
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.SupportRecoveryRequest, 0)
	for rows.Next() {
		var req domain.SupportRecoveryRequest
		var checker sql.NullString
		var decided sql.NullTime
		if err := rows.Scan(&req.ID, &req.TenantID, &req.TargetUserID, &req.MakerAdminID, &checker, &req.EvidenceRef, &req.Reason, &req.Status, &req.CreatedAt, &decided); err != nil {
			return nil, err
		}
		if checker.Valid {
			req.CheckerAdminID = &checker.String
		}
		if decided.Valid {
			t := decided.Time.UTC()
			req.DecidedAt = &t
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

func (r *mysqlSupportRecoveryRepository) GetByIDInTenant(ctx context.Context, tenantID, id string) (*domain.SupportRecoveryRequest, error) {
	var req domain.SupportRecoveryRequest
	var checker sql.NullString
	var decided sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, target_user_id, maker_admin_id, checker_admin_id, evidence_ref, reason, status, created_at, decided_at
		FROM support_recovery_requests WHERE tenant_id = ? AND id = ? LIMIT 1
	`, tenantID, id).Scan(&req.ID, &req.TenantID, &req.TargetUserID, &req.MakerAdminID, &checker, &req.EvidenceRef, &req.Reason, &req.Status, &req.CreatedAt, &decided)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if checker.Valid {
		req.CheckerAdminID = &checker.String
	}
	if decided.Valid {
		t := decided.Time.UTC()
		req.DecidedAt = &t
	}
	return &req, nil
}

func (r *mysqlSupportRecoveryRepository) Create(ctx context.Context, req *domain.SupportRecoveryRequest) error {
	log.Printf("[ALERT QUERY] INSERT support_recovery_requests id=%s tenant=%s target=%s", req.ID, req.TenantID, req.TargetUserID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO support_recovery_requests (id, tenant_id, target_user_id, maker_admin_id, evidence_ref, reason, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, req.ID, req.TenantID, req.TargetUserID, req.MakerAdminID, req.EvidenceRef, req.Reason, req.Status, req.CreatedAt.UTC())
	return err
}

func (r *mysqlSupportRecoveryRepository) DecideConditional(ctx context.Context, tenantID, id, checkerID, status string, decidedAt time.Time) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE support_recovery_requests status=%s id=%s tenant=%s", status, id, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE support_recovery_requests
		SET status = ?, checker_admin_id = ?, decided_at = ?
		WHERE tenant_id = ? AND id = ? AND status = 'pending'
	`, status, checkerID, decidedAt.UTC(), tenantID, id)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}
