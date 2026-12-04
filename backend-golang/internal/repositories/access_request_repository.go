package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const arColumns = "ar.id, ar.user_id, u.name, ar.role_id, r.name, ar.reason, ar.duration_hours, ar.status, ar.current_step, ar.requested_at, ar.expires_at"

type mysqlAccessRequestRepository struct {
	db *sql.DB
}

// NewAccessRequestRepository initializes a MySQL-backed AccessRequestRepository
func NewAccessRequestRepository(db *sql.DB) domain.AccessRequestRepository {
	return &mysqlAccessRequestRepository{db: db}
}

func (r *mysqlAccessRequestRepository) GetByID(ctx context.Context, id string) (*domain.AccessRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM access_requests ar 
		INNER JOIN iam_users u ON ar.user_id = u.id 
		INNER JOIN roles r ON ar.role_id = r.id 
		WHERE ar.id = ?`, arColumns)

	var ar domain.AccessRequest
	var expiresAt sql.NullTime

	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&ar.ID, &ar.UserID, &ar.UserName, &ar.RoleID, &ar.RoleName,
		&ar.Reason, &ar.DurationHours, &ar.Status, &ar.CurrentStep,
		&ar.RequestedAt, &expiresAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get access request: %w", err)
	}

	if expiresAt.Valid {
		ar.ExpiresAt = &expiresAt.Time
	}

	approvals, _ := r.getApprovals(ctx, ar.ID)
	ar.Approvals = approvals

	return &ar, nil
}

func (r *mysqlAccessRequestRepository) List(ctx context.Context, status, userID string) ([]domain.AccessRequest, error) {
	query := fmt.Sprintf(`SELECT %s FROM access_requests ar 
		INNER JOIN iam_users u ON ar.user_id = u.id 
		INNER JOIN roles r ON ar.role_id = r.id 
		WHERE (1 = 1)`, arColumns)

	var args []any
	if status != "" {
		query += " AND ar.status = ?"
		args = append(args, status)
	}
	if userID != "" {
		query += " AND ar.user_id = ?"
		args = append(args, userID)
	}
	query += " ORDER BY ar.requested_at DESC"

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list access requests: %w", err)
	}
	defer rows.Close()

	requests := make([]domain.AccessRequest, 0)
	for rows.Next() {
		var ar domain.AccessRequest
		var expiresAt sql.NullTime

		err := rows.Scan(
			&ar.ID, &ar.UserID, &ar.UserName, &ar.RoleID, &ar.RoleName,
			&ar.Reason, &ar.DurationHours, &ar.Status, &ar.CurrentStep,
			&ar.RequestedAt, &expiresAt,
		)
		if err == nil {
			if expiresAt.Valid {
				ar.ExpiresAt = &expiresAt.Time
			}
			requests = append(requests, ar)
		}
	}

	return requests, nil
}

func (r *mysqlAccessRequestRepository) getApprovals(ctx context.Context, requestID string) ([]domain.AccessRequestApproval, error) {
	query := `SELECT a.id, a.request_id, a.approver_id, u.name, a.step_name, a.decision, a.note, a.reviewed_at 
		FROM access_request_approvals a 
		INNER JOIN iam_users u ON a.approver_id = u.id 
		WHERE a.request_id = ? ORDER BY a.reviewed_at ASC`

	rows, err := r.db.QueryContext(ctx, query, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	approvals := make([]domain.AccessRequestApproval, 0)
	for rows.Next() {
		var app domain.AccessRequestApproval
		var note sql.NullString
		if err := rows.Scan(&app.ID, &app.RequestID, &app.ApproverID, &app.ApproverName, &app.StepName, &app.Decision, &note, &app.ReviewedAt); err == nil {
			app.Note = note.String
			approvals = append(approvals, app)
		}
	}
	return approvals, nil
}

func (r *mysqlAccessRequestRepository) Store(ctx context.Context, req *domain.AccessRequest) error {
	log.Printf("[ALERT QUERY] INSERT into access_requests for user: %s, role: %s (request ID: %s)", req.UserID, req.RoleID, req.ID)
	query := `INSERT INTO access_requests (id, user_id, role_id, reason, duration_hours, status, current_step, requested_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		req.ID, req.UserID, req.RoleID, req.Reason, req.DurationHours,
		req.Status, req.CurrentStep, req.RequestedAt, req.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store access request: %w", err)
	}
	return nil
}

func (r *mysqlAccessRequestRepository) UpdateStatus(ctx context.Context, id, status, currentStep string) error {
	log.Printf("[ALERT QUERY] UPDATE access_requests set status: %s for request ID: %s", status, id)
	query := `UPDATE access_requests SET status = ?, current_step = ? WHERE id = ?`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, status, currentStep, id)
	if err != nil {
		return fmt.Errorf("failed to update access request status: %w", err)
	}
	return nil
}

func (r *mysqlAccessRequestRepository) AddApproval(ctx context.Context, approval *domain.AccessRequestApproval) error {
	log.Printf("[ALERT QUERY] INSERT into access_request_approvals for request: %s by approver: %s", approval.RequestID, approval.ApproverID)
	query := `INSERT INTO access_request_approvals (id, request_id, approver_id, step_name, decision, note, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		approval.ID, approval.RequestID, approval.ApproverID,
		approval.StepName, approval.Decision, approval.Note, approval.ReviewedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to add access request approval: %w", err)
	}
	return nil
}
