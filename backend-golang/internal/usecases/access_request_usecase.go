package usecases

import (
	"context"
	"fmt"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

const (
	stepManagerApproval = "manager_approval"
	stepCompleted       = "completed"
	statusApproved      = "approved"
	statusRejected      = "rejected"
)

type arUsecase struct {
	arRepo   domain.AccessRequestRepository
	roleRepo domain.RoleRepository
	uow      domain.UnitOfWork
}

// NewAccessRequestUsecase creates a new AccessRequestUsecase instance
func NewAccessRequestUsecase(ar domain.AccessRequestRepository, rr domain.RoleRepository, uow domain.UnitOfWork) domain.AccessRequestUsecase {
	return &arUsecase{
		arRepo:   ar,
		roleRepo: rr,
		uow:      uow,
	}
}

func (u *arUsecase) SubmitRequest(ctx context.Context, req domain.AccessRequest) (*domain.AccessRequest, error) {
	if req.UserID == "" || req.RoleID == "" {
		return nil, fmt.Errorf("%w: user ID and role ID required", errs.ErrBadRequest)
	}

	req.ID = generateRandomID("req")
	req.Status = "pending"
	req.CurrentStep = stepManagerApproval
	req.RequestedAt = time.Now()

	if u.arRepo != nil {
		if err := u.arRepo.Store(ctx, &req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

func (u *arUsecase) ListRequests(ctx context.Context, status string) ([]domain.AccessRequest, error) {
	if u.arRepo == nil {
		return []domain.AccessRequest{}, nil
	}
	return u.arRepo.List(ctx, status, "")
}

func (u *arUsecase) ApproveRequest(ctx context.Context, id, operator, note string) (*domain.AccessRequest, error) {
	if id == "" || operator == "" {
		return nil, fmt.Errorf("%w: request ID and operator required", errs.ErrBadRequest)
	}

	req, err := u.arRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errs.ErrNotFound
	}

	now := time.Now()
	approval := &domain.AccessRequestApproval{
		ID:          generateRandomID("app"),
		RequestID:   id,
		ApproverID:  operator,
		StepName:    req.CurrentStep,
		Decision:    statusApproved,
		Note:        note,
		ReviewedAt:  now,
	}

	provisionRole := func(txCtx context.Context) error {
		if err := u.arRepo.AddApproval(txCtx, approval); err != nil {
			return err
		}
		if err := u.arRepo.UpdateStatus(txCtx, id, statusApproved, stepCompleted); err != nil {
			return err
		}

		if u.roleRepo != nil {
			var expiresAt *time.Time
			if req.DurationHours > 0 {
				exp := now.Add(time.Duration(req.DurationHours) * time.Hour)
				expiresAt = &exp
			}
			userRole := &domain.UserRole{
				ID:         generateRandomID("ur"),
				UserID:     req.UserID,
				RoleID:     req.RoleID,
				TenantID:   "default",
				ExpiresAt:  expiresAt,
				AssignedBy: operator,
				CreatedAt:  now,
			}
			if err := u.roleRepo.AssignRoleToUser(txCtx, userRole); err != nil {
				return err
			}
		}
		return nil
	}

	if u.uow != nil {
		if err := u.uow.Execute(ctx, provisionRole); err != nil {
			return nil, fmt.Errorf("transaction failed: %w", err)
		}
	} else {
		if err := provisionRole(ctx); err != nil {
			return nil, err
		}
	}

	req.Status = statusApproved
	req.CurrentStep = stepCompleted
	return req, nil
}

func (u *arUsecase) RejectRequest(ctx context.Context, id, operator, reason string) (*domain.AccessRequest, error) {
	if id == "" || operator == "" {
		return nil, fmt.Errorf("%w: request ID and operator required", errs.ErrBadRequest)
	}

	req, err := u.arRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errs.ErrNotFound
	}

	now := time.Now()
	approval := &domain.AccessRequestApproval{
		ID:         generateRandomID("app"),
		RequestID:  id,
		ApproverID: operator,
		StepName:   req.CurrentStep,
		Decision:   statusRejected,
		Note:       reason,
		ReviewedAt: now,
	}

	if err := u.arRepo.AddApproval(ctx, approval); err != nil {
		return nil, err
	}

	if err := u.arRepo.UpdateStatus(ctx, id, statusRejected, stepCompleted); err != nil {
		return nil, err
	}

	req.Status = statusRejected
	req.CurrentStep = stepCompleted
	return req, nil
}
