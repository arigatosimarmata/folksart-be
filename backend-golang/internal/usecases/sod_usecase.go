package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type SoDUsecase struct {
	sodRepo  domain.SoDRepository
	roleRepo domain.RoleRepository
	uow      domain.UnitOfWork
}

func NewSoDUsecase(sodRepo domain.SoDRepository, roleRepo domain.RoleRepository, uow domain.UnitOfWork) *SoDUsecase {
	return &SoDUsecase{sodRepo: sodRepo, roleRepo: roleRepo, uow: uow}
}

func (u *SoDUsecase) List(ctx context.Context) ([]domain.SoDRule, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	return u.sodRepo.ListInTenant(ctx, actor.TenantID)
}

func (u *SoDUsecase) Create(ctx context.Context, rule domain.SoDRule) (*domain.SoDRule, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	rule.RuleCode = strings.TrimSpace(rule.RuleCode)
	rule.RoleAID = strings.TrimSpace(rule.RoleAID)
	rule.RoleBID = strings.TrimSpace(rule.RoleBID)
	rule.Reason = strings.TrimSpace(rule.Reason)
	rule.EnforcementMode = strings.TrimSpace(rule.EnforcementMode)
	if rule.EnforcementMode == "" {
		rule.EnforcementMode = "block"
	}
	if rule.RuleCode == "" || rule.RoleAID == "" || rule.RoleBID == "" || rule.Reason == "" || rule.RoleAID == rule.RoleBID {
		return nil, fmt.Errorf("%w: ruleCode, distinct roleAId/roleBId, and reason are required", errs.ErrValidation)
	}
	if rule.EnforcementMode != "block" && rule.EnforcementMode != "require_security_approval" {
		return nil, fmt.Errorf("%w: enforcementMode must be block or require_security_approval", errs.ErrValidation)
	}
	if u.roleRepo != nil {
		ra, err := u.roleRepo.GetByID(ctx, rule.RoleAID)
		if err != nil || ra == nil || ra.TenantID != actor.TenantID {
			return nil, fmt.Errorf("%w: roleAId not found in tenant", errs.ErrNotFound)
		}
		rb, err := u.roleRepo.GetByID(ctx, rule.RoleBID)
		if err != nil || rb == nil || rb.TenantID != actor.TenantID {
			return nil, fmt.Errorf("%w: roleBId not found in tenant", errs.ErrNotFound)
		}
	}
	rule.ID = newUUIDv7String()
	rule.TenantID = actor.TenantID
	rule.IsActive = true
	rule.CreatedAt = time.Now().UTC()
	if rule.RoleAID > rule.RoleBID {
		rule.RoleAID, rule.RoleBID = rule.RoleBID, rule.RoleAID
	}
	if err := u.sodRepo.Store(ctx, &rule); err != nil {
		return nil, err
	}
	return &rule, nil
}

func (u *SoDUsecase) Update(ctx context.Context, id, mode, reason string, active *bool) (*domain.SoDRule, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	existing, err := u.sodRepo.GetByIDInTenant(ctx, actor.TenantID, id)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, errs.ErrNotFound
	}
	if strings.TrimSpace(mode) != "" {
		if mode != "block" && mode != "require_security_approval" {
			return nil, fmt.Errorf("%w: invalid enforcementMode", errs.ErrValidation)
		}
		existing.EnforcementMode = mode
	}
	if strings.TrimSpace(reason) != "" {
		existing.Reason = strings.TrimSpace(reason)
	}
	if active != nil {
		existing.IsActive = *active
	}
	if err := u.sodRepo.Update(ctx, existing); err != nil {
		return nil, err
	}
	return existing, nil
}

func (u *SoDUsecase) Delete(ctx context.Context, id string) error {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return err
	}
	existing, err := u.sodRepo.GetByIDInTenant(ctx, actor.TenantID, id)
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.ErrNotFound
	}
	return u.sodRepo.Delete(ctx, actor.TenantID, id)
}

// evaluateSoDConflicts checks active SoD rules for adding targetRoleID to membershipID.
func evaluateSoDConflicts(
	ctx context.Context,
	sodRepo domain.SoDRepository,
	tenantID, membershipID, targetRoleID string,
) (blockErr error, requiresSecurityApproval bool) {
	if sodRepo == nil || membershipID == "" || targetRoleID == "" {
		return nil, false
	}
	rules, err := sodRepo.ListInTenant(ctx, tenantID)
	if err != nil || len(rules) == 0 {
		return nil, false
	}
	heldIDs, err := sodRepo.ListActiveRoleIDsForMembership(ctx, membershipID)
	if err != nil || len(heldIDs) == 0 {
		return nil, false
	}
	held := make(map[string]struct{}, len(heldIDs))
	for _, r := range heldIDs {
		held[r] = struct{}{}
	}
	for _, rule := range rules {
		if !rule.IsActive {
			continue
		}
		var conflictRole string
		if rule.RoleAID == targetRoleID {
			conflictRole = rule.RoleBID
		} else if rule.RoleBID == targetRoleID {
			conflictRole = rule.RoleAID
		} else {
			continue
		}
		if _, ok := held[conflictRole]; ok {
			if rule.EnforcementMode == "require_security_approval" {
				requiresSecurityApproval = true
				continue
			}
			return fmt.Errorf("%w: %s (%s)", errs.ErrSoDViolation, rule.RuleCode, rule.Reason), false
		}
	}
	return nil, requiresSecurityApproval
}
