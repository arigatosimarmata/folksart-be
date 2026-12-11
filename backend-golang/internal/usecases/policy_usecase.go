package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type policyUsecase struct {
	policyRepo domain.PolicyRepository
	userRepo   domain.UserRepository
	authZRepo  domain.AuthZRepository
	uow        domain.UnitOfWork
	epochPub   *AuthZEpochPublisher
}

// NewPolicyUsecase creates a new PolicyUsecase instance
func NewPolicyUsecase(pr domain.PolicyRepository, ur domain.UserRepository) domain.PolicyUsecase {
	return &policyUsecase{
		policyRepo: pr,
		userRepo:   ur,
	}
}

// NewPolicyUsecaseWithDeps creates a PolicyUsecase wired with authoritative AuthZ version guards and post-commit epoch publishing.
func NewPolicyUsecaseWithDeps(
	pr domain.PolicyRepository,
	ur domain.UserRepository,
	authZRepo domain.AuthZRepository,
	uow domain.UnitOfWork,
	epochPub *AuthZEpochPublisher,
) domain.PolicyUsecase {
	return &policyUsecase{
		policyRepo: pr,
		userRepo:   ur,
		authZRepo:  authZRepo,
		uow:        uow,
		epochPub:   epochPub,
	}
}

func resolvePolicyTenant(ctx context.Context) string {
	if actor, ok := ctxutil.GetActor(ctx); ok && strings.TrimSpace(actor.TenantID) != "" {
		return strings.TrimSpace(actor.TenantID)
	}
	return "default"
}

func (u *policyUsecase) ListPolicies(ctx context.Context) ([]domain.Policy, error) {
	if u.policyRepo == nil {
		return []domain.Policy{}, nil
	}
	return u.policyRepo.List(ctx, resolvePolicyTenant(ctx), false)
}

func (u *policyUsecase) runPolicyMutation(ctx context.Context, tenantID string, requireEnforcePerm bool, fn func(txCtx context.Context) error) (int64, error) {
	if u.authZRepo == nil {
		if err := fn(ctx); err != nil {
			return 0, err
		}
		return 0, nil
	}
	actor, ok := ctxutil.GetActor(ctx)
	if !ok || strings.TrimSpace(actor.UserID) == "" || strings.TrimSpace(actor.TenantID) == "" {
		return 0, fmt.Errorf("%w: authenticated tenant actor required", errs.ErrUnauthorized)
	}
	if actor.TenantID != tenantID {
		return 0, errs.ErrNotFound
	}
	var newTenantVer int64
	execTx := func(txCtx context.Context) error {
		state, err := u.authZRepo.LockMemberAuthZStatePrimary(txCtx, tenantID, actor.UserID, true, "")
		if err != nil {
			return fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
		}
		if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
			return errs.ErrForbidden
		}
		if (actor.AuthZTenantVersion > 0 && state.TenantVersion < actor.AuthZTenantVersion) ||
			(actor.AuthZMemberVersion > 0 && state.MemberVersion < actor.AuthZMemberVersion) {
			return fmt.Errorf("%w: unconfirmed authz version during mutation", errs.ErrServiceUnavailable)
		}
		if !bundleHasPermission(state.Permissions, "authz:policy:manage") {
			return errs.ErrForbidden
		}
		if requireEnforcePerm && !bundleHasPermission(state.Permissions, "authz:policy:enforce") {
			return fmt.Errorf("%w: promoting policy to enforced requires authz:policy:enforce", errs.ErrForbidden)
		}
		if err := fn(txCtx); err != nil {
			return err
		}
		ver, err := u.authZRepo.BumpTenantAuthZVersion(txCtx, tenantID)
		if err != nil {
			return err
		}
		newTenantVer = ver
		return nil
	}
	if u.uow != nil {
		if err := u.uow.Execute(ctx, execTx); err != nil {
			return 0, err
		}
		return newTenantVer, nil
	}
	if err := execTx(ctx); err != nil {
		return 0, err
	}
	return newTenantVer, nil
}

func normalizePolicyMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return "dry_run", nil
	}
	if m != "dry_run" && m != "enforced" {
		return "", fmt.Errorf("%w: enforcementMode must be dry_run or enforced", errs.ErrValidation)
	}
	return m, nil
}

func (u *policyUsecase) CreatePolicy(ctx context.Context, p domain.Policy) (*domain.Policy, error) {
	if p.Name == "" || p.ResourcePattern == "" || p.ActionPattern == "" {
		return nil, fmt.Errorf("%w: policy name, resource and action pattern required", errs.ErrBadRequest)
	}
	if err := security.ValidateCEL(p.CELExpression); err != nil {
		return nil, fmt.Errorf("%w: invalid CEL expression: %v", errs.ErrValidation, err)
	}
	mode, err := normalizePolicyMode(p.EnforcementMode)
	if err != nil {
		return nil, err
	}

	tenantID := resolvePolicyTenant(ctx)
	p.ID = generateRandomID("pol")
	now := time.Now().UTC()
	p.CreatedAt = now
	p.UpdatedAt = now
	p.IsActive = true
	p.TenantID = tenantID
	p.EnforcementMode = mode

	if u.policyRepo != nil {
		newVer, err := u.runPolicyMutation(ctx, tenantID, mode == "enforced", func(txCtx context.Context) error {
			return u.policyRepo.Store(txCtx, &p)
		})
		if err != nil {
			return nil, err
		}
		if newVer > 0 && u.epochPub != nil {
			u.epochPub.PublishTenantEpoch(ctx, tenantID, "", newVer, 0)
		}
	}

	return &p, nil
}

func (u *policyUsecase) UpdatePolicy(ctx context.Context, id string, p domain.Policy) (*domain.Policy, error) {
	if err := security.ValidateCEL(p.CELExpression); err != nil {
		return nil, fmt.Errorf("%w: invalid CEL expression: %v", errs.ErrValidation, err)
	}
	if u.policyRepo == nil {
		return &p, nil
	}
	mode, err := normalizePolicyMode(p.EnforcementMode)
	if err != nil {
		return nil, err
	}

	tenantID := resolvePolicyTenant(ctx)
	var updated domain.Policy
	newVer, err := u.runPolicyMutation(ctx, tenantID, mode == "enforced", func(txCtx context.Context) error {
		existing, err := u.policyRepo.GetByID(txCtx, id)
		if err != nil {
			return err
		}
		if existing == nil || (existing.TenantID != "" && existing.TenantID != tenantID) {
			return errs.ErrNotFound
		}
		updated = p
		updated.ID = id
		updated.TenantID = existing.TenantID
		updated.EnforcementMode = mode
		if p.EnforcementMode == "" && existing.EnforcementMode != "" {
			updated.EnforcementMode = existing.EnforcementMode
		}
		updated.UpdatedAt = time.Now().UTC()
		return u.policyRepo.Update(txCtx, &updated)
	})
	if err != nil {
		return nil, err
	}
	if newVer > 0 && u.epochPub != nil {
		u.epochPub.PublishTenantEpoch(ctx, tenantID, "", newVer, 0)
	}
	return &updated, nil
}

func (u *policyUsecase) DeletePolicy(ctx context.Context, id string) error {
	if u.policyRepo == nil {
		return nil
	}
	tenantID := resolvePolicyTenant(ctx)
	newVer, err := u.runPolicyMutation(ctx, tenantID, false, func(txCtx context.Context) error {
		existing, err := u.policyRepo.GetByID(txCtx, id)
		if err != nil {
			return err
		}
		if existing == nil || (existing.TenantID != "" && existing.TenantID != tenantID) {
			return errs.ErrNotFound
		}
		return u.policyRepo.Delete(txCtx, id)
	})
	if err != nil {
		return err
	}
	if newVer > 0 && u.epochPub != nil {
		u.epochPub.PublishTenantEpoch(ctx, tenantID, "", newVer, 0)
	}
	return nil
}

func (u *policyUsecase) ValidatePolicy(ctx context.Context, id, userID, resource, action string) (*domain.PolicyValidationResult, error) {
	if u.policyRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}
	tenantID := resolvePolicyTenant(ctx)
	p, err := u.policyRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if p == nil || (p.TenantID != "" && p.TenantID != tenantID) {
		return nil, errs.ErrNotFound
	}
	res := &domain.PolicyValidationResult{
		PolicyID:        p.ID,
		EnforcementMode: nonEmpty(p.EnforcementMode, "dry_run"),
	}
	if synErr := security.ValidateCEL(p.CELExpression); synErr != nil {
		res.Valid = false
		res.SyntaxError = synErr.Error()
		return res, nil
	}
	res.Valid = true
	if strings.TrimSpace(userID) != "" && strings.TrimSpace(resource) != "" && strings.TrimSpace(action) != "" {
		var user *domain.IAMUser
		if u.userRepo != nil {
			var err error
			user, err = u.userRepo.GetByID(ctx, userID)
			if err != nil {
				return nil, err
			}
			if user == nil {
				return nil, errs.ErrNotFound
			}
		} else {
			user = &domain.IAMUser{ID: userID, TenantID: tenantID}
		}
		if matchesPattern(p.ResourcePattern, resource) && matchesPattern(p.ActionPattern, action) {
			ok, evalErr := security.EvalCEL(p.CELExpression, buildCELEnv(user, resource, action, tenantID))
			if evalErr != nil {
				res.Valid = false
				res.SyntaxError = evalErr.Error()
				return res, nil
			}
			res.Matched = ok
			if ok {
				res.DryRunDecision = p.Effect
			}
		}
	}
	return res, nil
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

	if user.Status == "Banned" || user.Status == "Deactivated" || user.Status == "Closed" {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "deny",
			Reason:   "Subject principal status is not Active",
		}, nil
	}

	tenantID := resolvePolicyTenant(ctx)
	var shadowNotes []string
	if u.policyRepo != nil {
		policies, listErr := u.policyRepo.List(ctx, tenantID, true)
		if listErr == nil {
			env := buildCELEnv(user, resource, action, tenantID)
			for i := range policies {
				p := &policies[i]
				if !matchesPattern(p.ResourcePattern, resource) || !matchesPattern(p.ActionPattern, action) {
					continue
				}
				matched, evalErr := security.EvalCEL(p.CELExpression, env)
				if evalErr != nil || !matched {
					continue
				}
				if strings.EqualFold(p.EnforcementMode, "enforced") {
					return &domain.PolicyEvaluation{
						UserID:        userID,
						Resource:      resource,
						Action:        action,
						Decision:      nonEmpty(p.Effect, "deny"),
						MatchedPolicy: p,
						Reason:        "Enforced CEL policy matched: " + p.Name,
					}, nil
				}
				shadowNotes = append(shadowNotes, fmt.Sprintf("dry_run[%s->%s]", p.Name, p.Effect))
			}
		}
	}

	if user.Role == "Administrator" {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "allow",
			Reason:   appendShadowNote("Administrator Superuser Override Policy matched", shadowNotes),
		}, nil
	}

	if strings.HasPrefix(resource, "finance:") && user.RiskScore > 70 {
		return &domain.PolicyEvaluation{
			UserID:   userID,
			Resource: resource,
			Action:   action,
			Decision: "deny",
			Reason:   appendShadowNote("Risk score exceeds permissible threshold for finance resource", shadowNotes),
		}, nil
	}

	return &domain.PolicyEvaluation{
		UserID:   userID,
		Resource: resource,
		Action:   action,
		Decision: "allow",
		Reason:   appendShadowNote("Default standard policy matched", shadowNotes),
	}, nil
}

func buildCELEnv(u *domain.IAMUser, resource, action, tenantID string) map[string]any {
	return map[string]any{
		"subject.id":         u.ID,
		"subject.role":       u.Role,
		"subject.status":     u.Status,
		"subject.userType":   u.UserType,
		"subject.kycStatus":  u.KYCStatus,
		"subject.department": u.Department,
		"subject.riskScore":  u.RiskScore,
		"subject.mfaEnabled": u.MFAEnabled,
		"resource":           resource,
		"action":             action,
		"tenant.id":          tenantID,
	}
}

func matchesPattern(pattern, value string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "*" || pattern == "" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == value
}

func appendShadowNote(base string, shadows []string) string {
	if len(shadows) == 0 {
		return base
	}
	return base + " (shadow: " + strings.Join(shadows, ", ") + ")"
}
