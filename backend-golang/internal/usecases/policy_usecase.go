package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type policyUsecase struct {
	policyRepo domain.PolicyRepository
	userRepo   domain.UserRepository
}

// NewPolicyUsecase creates a new PolicyUsecase instance
func NewPolicyUsecase(pr domain.PolicyRepository, ur domain.UserRepository) domain.PolicyUsecase {
	return &policyUsecase{
		policyRepo: pr,
		userRepo:   ur,
	}
}

func (u *policyUsecase) ListPolicies(ctx context.Context) ([]domain.Policy, error) {
	if u.policyRepo == nil {
		return []domain.Policy{}, nil
	}
	return u.policyRepo.List(ctx, "default", false)
}

func (u *policyUsecase) CreatePolicy(ctx context.Context, p domain.Policy) (*domain.Policy, error) {
	if p.Name == "" || p.ResourcePattern == "" || p.ActionPattern == "" {
		return nil, fmt.Errorf("%w: policy name, resource and action pattern required", errs.ErrBadRequest)
	}

	p.ID = generateRandomID("pol")
	p.CreatedAt = time.Now()
	p.UpdatedAt = time.Now()
	p.IsActive = true
	p.TenantID = "default"

	if u.policyRepo != nil {
		if err := u.policyRepo.Store(ctx, &p); err != nil {
			return nil, err
		}
	}

	return &p, nil
}

func (u *policyUsecase) UpdatePolicy(ctx context.Context, id string, p domain.Policy) (*domain.Policy, error) {
	if u.policyRepo == nil {
		return &p, nil
	}

	existing, err := u.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, errs.ErrNotFound
	}

	p.ID = id
	p.UpdatedAt = time.Now()
	if err := u.policyRepo.Update(ctx, &p); err != nil {
		return nil, err
	}

	return &p, nil
}

func (u *policyUsecase) DeletePolicy(ctx context.Context, id string) error {
	if u.policyRepo == nil {
		return nil
	}
	return u.policyRepo.Delete(ctx, id)
}

func (u *policyUsecase) Evaluate(ctx context.Context, userID, resource, action string) (*domain.PolicyEvaluation, error) {
	if userID == "" || resource == "" || action == "" {
		return nil, fmt.Errorf("%w: userID, resource, and action required for evaluation", errs.ErrBadRequest)
	}

	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}

	if user.Status == "Banned" || user.Status == "Deactivated" {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "deny",
			Reason:   "Subject principal status is not Active",
		}, nil
	}

	if user.Role == "Administrator" {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "allow",
			Reason:   "Administrator Superuser Override Policy matched",
		}, nil
	}

	if strings.HasPrefix(resource, "finance:") && user.RiskScore > 70 {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "deny",
			Reason:   "Risk score exceeds permissible threshold for finance resource",
		}, nil
	}

	return &domain.PolicyEvaluation{
		UserID:   userID,
		Resource: resource,
		Action:   action,
		Decision: "allow",
		Reason:   "Default standard policy matched",
	}, nil
}
