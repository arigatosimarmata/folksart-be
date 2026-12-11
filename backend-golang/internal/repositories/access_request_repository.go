package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const arColumns = "ar.id, ar.tenant_id, ar.requester_membership_id, tm.user_id, u.name, ar.role_id, r.name, ar.delegate_approver_id, ar.idempotency_key, ar.reason, ar.duration_hours, ar.status, ar.current_step, ar.requested_at, ar.expires_at, ar.finalized_at"

type mysqlAccessRequestRepository struct {
	db *sql.DB
}

// NewAccessRequestRepository initializes a MySQL-backed AccessRequestRepository.
func NewAccessRequestRepository(db *sql.DB) domain.AccessRequestRepository {
	return &mysqlAccessRequestRepository{db: db}
}

func (r *mysqlAccessRequestRepository) GetByIDInTenant(ctx context.Context, tenantID, id string) (*domain.AccessRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM access_requests ar
		INNER JOIN tenant_memberships tm ON ar.requester_membership_id = tm.id
		INNER JOIN iam_users u ON tm.user_id = u.id
		INNER JOIN roles r ON ar.role_id = r.id
		WHERE ar.id = ? AND ar.tenant_id = ?`, arColumns)

	exec := getTxOrDB(ctx, r.db)
	ar, err := scanAccessRequest(exec.QueryRowContext(ctx, query, id, tenantID))
	if err != nil || ar == nil {
		return ar, err
	}

	approvals, err := r.getApprovals(ctx, ar.ID)
	if err != nil {
		return nil, err
	}
	ar.Approvals = approvals
	return ar, nil
}

func (r *mysqlAccessRequestRepository) GetByIdempotencyKey(ctx context.Context, tenantID, idempotencyKey string) (*domain.AccessRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM access_requests ar
		INNER JOIN tenant_memberships tm ON ar.requester_membership_id = tm.id
		INNER JOIN iam_users u ON tm.user_id = u.id
		INNER JOIN roles r ON ar.role_id = r.id
		WHERE ar.tenant_id = ? AND ar.idempotency_key = ? LIMIT 1`, arColumns)

	exec := getTxOrDB(ctx, r.db)
	return scanAccessRequest(exec.QueryRowContext(ctx, query, tenantID, idempotencyKey))
}

func scanAccessRequest(scanner interface{ Scan(dest ...any) error }) (*domain.AccessRequest, error) {
	var ar domain.AccessRequest
	var delegate sql.NullString
	var expiresAt, finalizedAt sql.NullTime
	err := scanner.Scan(
		&ar.ID, &ar.TenantID, &ar.RequesterMembershipID, &ar.UserID, &ar.UserName,
		&ar.RoleID, &ar.RoleName, &delegate, &ar.IdempotencyKey, &ar.Reason, &ar.DurationHours,
		&ar.Status, &ar.CurrentStep, &ar.RequestedAt, &expiresAt, &finalizedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan access request: %w", err)
	}
	if delegate.Valid && delegate.String != "" {
		ar.DelegateApproverID = &delegate.String
	}
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		ar.ExpiresAt = &t
	}
	if finalizedAt.Valid {
		t := finalizedAt.Time.UTC()
		ar.FinalizedAt = &t
	}
	return &ar, nil
}

func (r *mysqlAccessRequestRepository) ListInTenant(ctx context.Context, tenantID, status, requesterMembershipID string) ([]domain.AccessRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM access_requests ar
		INNER JOIN tenant_memberships tm ON ar.requester_membership_id = tm.id
		INNER JOIN iam_users u ON tm.user_id = u.id
		INNER JOIN roles r ON ar.role_id = r.id
		WHERE ar.tenant_id = ?`, arColumns)

	args := []any{tenantID}
	if status != "" {
		query += " AND ar.status = ?"
		args = append(args, status)
	}
	if requesterMembershipID != "" {
		query += " AND ar.requester_membership_id = ?"
		args = append(args, requesterMembershipID)
	}
	query += " ORDER BY ar.requested_at DESC"

	exec := getTxOrDB(ctx, r.db)
	rows, err := exec.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list access requests: %w", err)
	}
	defer rows.Close()

	requests := make([]domain.AccessRequest, 0)
	for rows.Next() {
		ar, err := scanAccessRequest(rows)
		if err != nil {
			return nil, err
		}
		if ar != nil {
			requests = append(requests, *ar)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate access requests: %w", err)
	}
	return requests, rows.Close()
}

func (r *mysqlAccessRequestRepository) getApprovals(ctx context.Context, requestID string) ([]domain.AccessRequestApproval, error) {
	exec := getTxOrDB(ctx, r.db)
	query := `SELECT a.id, a.request_id, a.approver_id, u.name, a.step_name, a.decision, a.note, a.reviewed_at
		FROM access_request_approvals a
		INNER JOIN iam_users u ON a.approver_id = u.id
		WHERE a.request_id = ? ORDER BY a.reviewed_at ASC`

	rows, err := exec.QueryContext(ctx, query, requestID)
	if err != nil {
		return nil, fmt.Errorf("failed to query access request approvals: %w", err)
	}
	defer rows.Close()

	approvals := make([]domain.AccessRequestApproval, 0)
	for rows.Next() {
		var app domain.AccessRequestApproval
		var note sql.NullString
		if err := rows.Scan(&app.ID, &app.RequestID, &app.ApproverID, &app.ApproverName, &app.StepName, &app.Decision, &note, &app.ReviewedAt); err != nil {
			return nil, fmt.Errorf("failed to scan access request approval: %w", err)
		}
		app.Note = note.String
		approvals = append(approvals, app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate access request approvals: %w", err)
	}
	return approvals, rows.Close()
}

func (r *mysqlAccessRequestRepository) Store(ctx context.Context, req *domain.AccessRequest) error {
	log.Printf("[ALERT QUERY] INSERT into access_requests for tenant: %s, membership: %s, role: %s (request ID: %s)", req.TenantID, req.RequesterMembershipID, req.RoleID, req.ID)
	query := `INSERT INTO access_requests (id, tenant_id, requester_membership_id, role_id, delegate_approver_id, idempotency_key, reason, duration_hours, status, current_step, requested_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	exec := getTxOrDB(ctx, r.db)
	_, err := exec.ExecContext(ctx, query,
		req.ID, req.TenantID, req.RequesterMembershipID, req.RoleID, req.DelegateApproverID, req.IdempotencyKey, req.Reason, req.DurationHours,
		req.Status, req.CurrentStep, req.RequestedAt.UTC(), req.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store access request: %w", err)
	}
	return nil
}

func (r *mysqlAccessRequestRepository) FinalizeStatusConditional(
	ctx context.Context,
	tenantID, id, newStatus, currentStep string,
	expiresAt *time.Time,
	finalizedAt time.Time,
) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE access_requests status=%s WHERE id=%s AND tenant=%s AND status='pending'", newStatus, id, tenantID)
	query := `UPDATE access_requests SET status = ?, current_step = ?, expires_at = ?, finalized_at = ? WHERE id = ? AND tenant_id = ? AND status = 'pending'`

	exec := getTxOrDB(ctx, r.db)
	res, err := exec.ExecContext(ctx, query, newStatus, currentStep, expiresAt, finalizedAt.UTC(), id, tenantID)
	if err != nil {
		return false, fmt.Errorf("failed to conditionally update access request status: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read access request rows affected: %w", err)
	}
	return affected == 1, nil
}

func (r *mysqlAccessRequestRepository) AddApproval(ctx context.Context, approval *domain.AccessRequestApproval) error {
	log.Printf("[ALERT QUERY] INSERT into access_request_approvals for request: %s by approver: %s", approval.RequestID, approval.ApproverID)
	query := `INSERT INTO access_request_approvals (id, request_id, approver_id, step_name, decision, note, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`

	exec := getTxOrDB(ctx, r.db)
	_, err := exec.ExecContext(ctx, query,
		approval.ID, approval.RequestID, approval.ApproverID,
		approval.StepName, approval.Decision, approval.Note, approval.ReviewedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("failed to add access request approval: %w", err)
	}
	return nil
}

func (r *mysqlAccessRequestRepository) AdvanceStepConditional(ctx context.Context, tenantID, id, expectedStep, nextStep string) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE access_requests current_step=%s id=%s tenant=%s", nextStep, id, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE access_requests SET current_step = ?
		WHERE id = ? AND tenant_id = ? AND status = 'pending' AND current_step = ?
	`, nextStep, id, tenantID, expectedStep)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlAccessRequestRepository) SetDelegateApprover(ctx context.Context, tenantID, id, delegateApproverID string) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE access_requests delegate_approver_id=%s id=%s", delegateApproverID, id)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE access_requests SET delegate_approver_id = ?
		WHERE id = ? AND tenant_id = ? AND status = 'pending'
	`, delegateApproverID, id, tenantID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlAccessRequestRepository) ExpireOverdueJITAssignments(ctx context.Context, now time.Time) (int64, error) {
	exec := getTxOrDB(ctx, r.db)
	res, err := exec.ExecContext(ctx, `
		UPDATE access_requests SET status = 'expired'
		WHERE status = 'approved' AND expires_at IS NOT NULL AND expires_at <= ?
	`, now.UTC())
	if err != nil {
		return 0, err
	}
	expiredAR, _ := res.RowsAffected()
	_, _ = exec.ExecContext(ctx, `
		DELETE FROM user_roles WHERE source = 'jit' AND expires_at IS NOT NULL AND expires_at <= ?
	`, now.UTC())
	return expiredAR, nil
}
