package repositories

import (
	"context"
	"database/sql"
	"log"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlKillSwitchRepository struct {
	db *sql.DB
}

func NewKillSwitchRepository(db *sql.DB) domain.KillSwitchRepository {
	return &mysqlKillSwitchRepository{db: db}
}

func (r *mysqlKillSwitchRepository) CreateKillSwitchRequest(ctx context.Context, req *domain.TenantKillSwitchRequest) error {
	log.Printf("[ALERT QUERY] INSERT tenant_killswitch_requests tenant=%s scope=%s emergency=%t", req.TenantID, req.Scope, req.Emergency)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenant_killswitch_requests (id, tenant_id, scope, reason, emergency, initiator_id, approver_id, status, created_at, executed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, req.ID, req.TenantID, req.Scope, req.Reason, req.Emergency, req.InitiatorID, req.ApproverID, req.Status, req.CreatedAt.UTC(), req.ExecutedAt)
	return err
}

func (r *mysqlKillSwitchRepository) GetKillSwitchRequest(ctx context.Context, tenantID, id string) (*domain.TenantKillSwitchRequest, error) {
	var req domain.TenantKillSwitchRequest
	var approver sql.NullString
	var execAt sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, scope, reason, emergency, initiator_id, approver_id, status, created_at, executed_at
		FROM tenant_killswitch_requests
		WHERE tenant_id = ? AND id = ?
		LIMIT 1
	`, tenantID, id).Scan(&req.ID, &req.TenantID, &req.Scope, &req.Reason, &req.Emergency, &req.InitiatorID, &approver, &req.Status, &req.CreatedAt, &execAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if approver.Valid {
		req.ApproverID = &approver.String
	}
	if execAt.Valid {
		t := execAt.Time.UTC()
		req.ExecutedAt = &t
	}
	return &req, nil
}

func (r *mysqlKillSwitchRepository) ListKillSwitchRequests(ctx context.Context, tenantID string) ([]domain.TenantKillSwitchRequest, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, tenant_id, scope, reason, emergency, initiator_id, approver_id, status, created_at, executed_at
		FROM tenant_killswitch_requests
		WHERE tenant_id = ?
		ORDER BY created_at DESC LIMIT 50
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.TenantKillSwitchRequest, 0)
	for rows.Next() {
		var req domain.TenantKillSwitchRequest
		var approver sql.NullString
		var execAt sql.NullTime
		if err := rows.Scan(&req.ID, &req.TenantID, &req.Scope, &req.Reason, &req.Emergency, &req.InitiatorID, &approver, &req.Status, &req.CreatedAt, &execAt); err != nil {
			return nil, err
		}
		if approver.Valid {
			req.ApproverID = &approver.String
		}
		if execAt.Valid {
			t := execAt.Time.UTC()
			req.ExecutedAt = &t
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

func (r *mysqlKillSwitchRepository) ApproveKillSwitchConditional(ctx context.Context, tenantID, id, approverID string, executedAt time.Time) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE tenant_killswitch_requests status=executed id=%s tenant=%s", id, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE tenant_killswitch_requests
		SET status = 'executed', approver_id = ?, executed_at = ?
		WHERE tenant_id = ? AND id = ? AND status = 'pending'
	`, approverID, executedAt.UTC(), tenantID, id)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}
