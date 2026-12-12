package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

const (
	stepL1Manager   = "l1_manager"
	stepL2Security  = "l2_security"
	stepCompleted   = "completed"
	statusApproved  = "approved"
	statusRejected  = "rejected"
	maxJITHours     = 72
	stepUpMFAMaxAge = 5 * time.Minute
)

type AccessRequestUsecaseDeps struct {
	ARRepo         domain.AccessRequestRepository
	ARPhase3Repo   domain.AccessRequestPhase3Repository
	RoleRepo       domain.RoleRepository
	AuthZRepo      domain.AuthZRepository
	SoDRepo        domain.SoDRepository
	AuthZ          domain.AuthZEvaluator
	IdemRepo       domain.IdempotencyRepository
	UoW            domain.UnitOfWork
	EpochPublisher *AuthZEpochPublisher
}

type arUsecase struct {
	arRepo       domain.AccessRequestRepository
	arPhase3Repo domain.AccessRequestPhase3Repository
	roleRepo     domain.RoleRepository
	authZRepo    domain.AuthZRepository
	sodRepo      domain.SoDRepository
	authZ        domain.AuthZEvaluator
	idemRepo     domain.IdempotencyRepository
	uow          domain.UnitOfWork
	epochPub     *AuthZEpochPublisher
}

// NewAccessRequestUsecase creates a basic AccessRequestUsecase (prefer NewAccessRequestUsecaseWithDeps).
func NewAccessRequestUsecase(ar domain.AccessRequestRepository, rr domain.RoleRepository, uow domain.UnitOfWork) domain.AccessRequestUsecase {
	var p3 domain.AccessRequestPhase3Repository
	if r, ok := ar.(domain.AccessRequestPhase3Repository); ok {
		p3 = r
	}
	return &arUsecase{
		arRepo:       ar,
		arPhase3Repo: p3,
		roleRepo:     rr,
		uow:          uow,
	}
}

// NewAccessRequestUsecaseWithDeps initializes a tenant-isolated, transactional JIT AccessRequestUsecase.
func NewAccessRequestUsecaseWithDeps(deps AccessRequestUsecaseDeps) domain.AccessRequestUsecase {
	p3 := deps.ARPhase3Repo
	if p3 == nil {
		if r, ok := deps.ARRepo.(domain.AccessRequestPhase3Repository); ok {
			p3 = r
		}
	}
	return &arUsecase{
		arRepo:       deps.ARRepo,
		arPhase3Repo: p3,
		roleRepo:     deps.RoleRepo,
		authZRepo:    deps.AuthZRepo,
		sodRepo:      deps.SoDRepo,
		authZ:        deps.AuthZ,
		idemRepo:     deps.IdemRepo,
		uow:          deps.UoW,
		epochPub:     deps.EpochPublisher,
	}
}

func (u *arUsecase) SubmitRequest(ctx context.Context, req domain.AccessRequest, idempotencyKey string) (*domain.AccessRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if reqUserID := strings.TrimSpace(req.UserID); reqUserID != "" && reqUserID != actor.UserID {
		return nil, fmt.Errorf("%w: cannot submit JIT access request for another user", errs.ErrForbidden)
	}
	roleID := strings.TrimSpace(req.RoleID)
	reason := strings.TrimSpace(req.Reason)
	if roleID == "" || reason == "" {
		return nil, fmt.Errorf("%w: roleId and reason are required", errs.ErrValidation)
	}
	if len(reason) > 1000 {
		return nil, fmt.Errorf("%w: reason exceeds 1000 characters", errs.ErrValidation)
	}
	durationHours := req.DurationHours
	if durationHours == 0 {
		durationHours = 4
	}
	if durationHours < 1 || durationHours > maxJITHours {
		return nil, fmt.Errorf("%w: durationHours must be between 1 and %d", errs.ErrValidation, maxJITHours)
	}
	if u.arRepo == nil || u.roleRepo == nil {
		return nil, fmt.Errorf("%w: access request persistence unavailable", errs.ErrServiceUnavailable)
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	idemScope := fmt.Sprintf("iga:submit:%s:%s", actor.TenantID, actor.UserID)
	reqHash := hashCanonicalParts(roleID, fmt.Sprintf("%d", durationHours), reason)
	now := time.Now().UTC()

	var delegatePtr *string
	if req.DelegateApproverID != nil && strings.TrimSpace(*req.DelegateApproverID) != "" {
		d := strings.TrimSpace(*req.DelegateApproverID)
		if d == actor.UserID {
			return nil, fmt.Errorf("%w: requester cannot delegate approval to self (SOD-05)", errs.ErrSoDViolation)
		}
		delegatePtr = &d
	}

	var result *domain.AccessRequest
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		actorState, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
		if authErr != nil {
			return authErr
		}
		if !hasAnyPerm(permSet, "iga:request:create") {
			return fmt.Errorf("%w: missing required permission iga:request:create", errs.ErrForbidden)
		}

		if delegatePtr != nil {
			if _, delUserID, resErr := u.roleRepo.ResolveTenantMembership(txCtx, actor.TenantID, *delegatePtr); resErr != nil {
				return fmt.Errorf("%w: delegate approver not found in tenant", errs.ErrNotFound)
			} else if delUserID == actor.UserID {
				return fmt.Errorf("%w: requester cannot delegate approval to self (SOD-05)", errs.ErrSoDViolation)
			} else if delUserID != "" {
				d := delUserID
				delegatePtr = &d
			}
		}

		dbIdemKey := "auto-" + newUUIDv7String()
		if idemKey != "" {
			dbIdemKey = hashCanonicalParts(actorState.MembershipID, idemKey)
			if cached, idemErr := acquireIdempotencyInTx[domain.AccessRequest](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = cached
				return nil
			}
			existing, err := u.arRepo.GetByIdempotencyKey(txCtx, actor.TenantID, dbIdemKey)
			if err != nil {
				return err
			}
			if existing == nil {
				existing, err = u.arRepo.GetByIdempotencyKey(txCtx, actor.TenantID, idemKey)
				if err != nil {
					return err
				}
			}
			if existing != nil && existing.RequesterMembershipID == actorState.MembershipID {
				if hashCanonicalParts(existing.RoleID, fmt.Sprintf("%d", existing.DurationHours), existing.Reason) != reqHash {
					return errs.ErrUnprocessableEntity
				}
				result = existing
				return completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, existing)
			}
		}

		role, err := u.roleRepo.GetByID(txCtx, roleID)
		if err != nil {
			return err
		}
		if role == nil || role.TenantID != actor.TenantID {
			return fmt.Errorf("%w: role not found in tenant", errs.ErrNotFound)
		}

		if blockErr, _ := evaluateSoDConflicts(txCtx, u.sodRepo, actor.TenantID, actorState.MembershipID, role.ID); blockErr != nil {
			return blockErr
		}

		initialStep := stepL1Manager
		if isPrivilegedJITRole(role) && !req.MultiStage {
			initialStep = stepL2Security
		}

		created := &domain.AccessRequest{
			ID:                    newUUIDv7String(),
			TenantID:              actor.TenantID,
			RequesterMembershipID: actorState.MembershipID,
			UserID:                actor.UserID,
			RoleID:                role.ID,
			RoleName:              role.Name,
			DelegateApproverID:    delegatePtr,
			IdempotencyKey:        dbIdemKey,
			Reason:                reason,
			DurationHours:         durationHours,
			Status:                "pending",
			CurrentStep:           initialStep,
			RequestedAt:           now,
		}
		if err := u.arRepo.Store(txCtx, created); err != nil {
			return err
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, created); err != nil {
			return err
		}
		result = created
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (u *arUsecase) ListRequests(ctx context.Context, status string) ([]domain.AccessRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	status = strings.TrimSpace(status)
	if status != "" && !isValidAccessRequestStatus(status) {
		return nil, fmt.Errorf("%w: invalid status filter %q", errs.ErrValidation, status)
	}
	if u.arRepo == nil || u.authZRepo == nil {
		return nil, fmt.Errorf("%w: access request repository unavailable", errs.ErrServiceUnavailable)
	}

	state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, actor.TenantID, actor.UserID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
		return nil, errs.ErrForbidden
	}

	permSet := toPermSet(state.Permissions)
	if hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2", "iga:review:manage") {
		return u.arRepo.ListInTenant(ctx, actor.TenantID, status, "")
	}
	list, err := u.arRepo.ListInTenant(ctx, actor.TenantID, status, "")
	if err != nil {
		return nil, err
	}
	if hasAnyPerm(permSet, "iga:request:create") {
		out := make([]domain.AccessRequest, 0)
		for _, r := range list {
			if r.RequesterMembershipID == state.MembershipID || (r.DelegateApproverID != nil && *r.DelegateApproverID == actor.UserID) {
				out = append(out, r)
			}
		}
		return out, nil
	}
	return nil, errs.ErrForbidden
}

func (u *arUsecase) ApproveRequest(ctx context.Context, id, idempotencyKey, note string) (*domain.AccessRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	idemKey := strings.TrimSpace(idempotencyKey)
	note = strings.TrimSpace(note)
	if id == "" || idemKey == "" {
		return nil, fmt.Errorf("%w: access request ID and Idempotency-Key header are required", errs.ErrValidation)
	}
	if len(note) > 1000 {
		return nil, fmt.Errorf("%w: note exceeds 1000 characters", errs.ErrValidation)
	}
	if u.arRepo == nil || u.roleRepo == nil {
		return nil, fmt.Errorf("%w: access request persistence unavailable", errs.ErrServiceUnavailable)
	}

	idemScope := fmt.Sprintf("iga:approve:%s:%s:%s", actor.TenantID, actor.UserID, id)
	reqHash := hashCanonicalParts("approve", note)
	now := time.Now().UTC()

	var (
		result       *domain.AccessRequest
		replayed     bool
		newMemberVer int64
		targetUserID string
		targetMemID  string
	)
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		req, role, actorState, stepName, needsL2Next, err := u.authorizeDecisionInTx(txCtx, actor, id, false)
		if err != nil {
			return err
		}
		if actorState.MembershipID == req.RequesterMembershipID {
			return fmt.Errorf("%w: requester cannot approve own access request (SOD-05)", errs.ErrSoDViolation)
		}
		if cached, idemErr := acquireIdempotencyInTx[domain.AccessRequest](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
			return idemErr
		} else if cached != nil {
			replayed = true
			result = cached
			return nil
		}

		// Re-check SoD blocking rules before provisioning
		if blockErr, _ := evaluateSoDConflicts(txCtx, u.sodRepo, actor.TenantID, req.RequesterMembershipID, role.ID); blockErr != nil {
			return blockErr
		}

		if needsL2Next && u.arPhase3Repo != nil {
			advanced, err := u.arPhase3Repo.AdvanceStepConditional(txCtx, actor.TenantID, id, stepL1Manager, stepL2Security)
			if err != nil {
				return err
			}
			if !advanced {
				return fmt.Errorf("%w: access request step already decided", errs.ErrRequestAlreadyFinalized)
			}
			approval := &domain.AccessRequestApproval{
				ID:         newUUIDv7String(),
				RequestID:  id,
				ApproverID: actor.UserID,
				StepName:   stepL1Manager,
				Decision:   statusApproved,
				Note:       note,
				ReviewedAt: now,
			}
			if err := u.arRepo.AddApproval(txCtx, approval); err != nil {
				return err
			}
			req.CurrentStep = stepL2Security
			req.Approvals = append(req.Approvals, *approval)
			if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, req); err != nil {
				return err
			}
			result = req
			return nil
		}

		hours := req.DurationHours
		if hours <= 0 {
			hours = 4
		}
		expiresAt := now.Add(time.Duration(hours) * time.Hour)
		updated, err := u.arRepo.FinalizeStatusConditional(txCtx, actor.TenantID, id, statusApproved, stepCompleted, &expiresAt, now)
		if err != nil {
			return err
		}
		if !updated {
			return fmt.Errorf("%w: access request already finalized", errs.ErrRequestAlreadyFinalized)
		}

		approval := &domain.AccessRequestApproval{
			ID:         newUUIDv7String(),
			RequestID:  id,
			ApproverID: actor.UserID,
			StepName:   stepName,
			Decision:   statusApproved,
			Note:       note,
			ReviewedAt: now,
		}
		if err := u.arRepo.AddApproval(txCtx, approval); err != nil {
			return err
		}

		newMemberVer, err = u.roleRepo.AssignRoleAndBumpMemberEpoch(txCtx, &domain.UserRole{
			ID:           newUUIDv7String(),
			TenantID:     actor.TenantID,
			MembershipID: req.RequesterMembershipID,
			UserID:       req.UserID,
			RoleID:       role.ID,
			Source:       "jit",
			AssignedBy:   actor.UserID,
			ExpiresAt:    &expiresAt,
			CreatedAt:    now,
		})
		if err != nil {
			return err
		}

		targetUserID = req.UserID
		targetMemID = req.RequesterMembershipID
		req.Status = statusApproved
		req.CurrentStep = stepCompleted
		req.ExpiresAt = &expiresAt
		req.FinalizedAt = &now
		req.Approvals = append(req.Approvals, *approval)

		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, req); err != nil {
			return err
		}
		result = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !replayed && newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, targetUserID, targetMemID, newMemberVer)
	}
	return result, nil
}

func (u *arUsecase) RejectRequest(ctx context.Context, id, idempotencyKey, reason string) (*domain.AccessRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	idemKey := strings.TrimSpace(idempotencyKey)
	reason = strings.TrimSpace(reason)
	if id == "" || idemKey == "" || reason == "" {
		return nil, fmt.Errorf("%w: access request ID, Idempotency-Key header, and reason are required", errs.ErrValidation)
	}
	if len(reason) > 1000 {
		return nil, fmt.Errorf("%w: reason exceeds 1000 characters", errs.ErrValidation)
	}
	if u.arRepo == nil || u.roleRepo == nil {
		return nil, fmt.Errorf("%w: access request persistence unavailable", errs.ErrServiceUnavailable)
	}

	idemScope := fmt.Sprintf("iga:reject:%s:%s:%s", actor.TenantID, actor.UserID, id)
	reqHash := hashCanonicalParts("reject", reason)
	now := time.Now().UTC()

	var result *domain.AccessRequest
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		req, _, actorState, stepName, _, err := u.authorizeDecisionInTx(txCtx, actor, id, true)
		if err != nil {
			return err
		}
		if actorState.MembershipID == req.RequesterMembershipID {
			return fmt.Errorf("%w: requester cannot reject own access request (SOD-05)", errs.ErrSoDViolation)
		}
		if cached, idemErr := acquireIdempotencyInTx[domain.AccessRequest](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
			return idemErr
		} else if cached != nil {
			result = cached
			return nil
		}

		updated, err := u.arRepo.FinalizeStatusConditional(txCtx, actor.TenantID, id, statusRejected, stepCompleted, nil, now)
		if err != nil {
			return err
		}
		if !updated {
			return fmt.Errorf("%w: access request already finalized", errs.ErrRequestAlreadyFinalized)
		}

		approval := &domain.AccessRequestApproval{
			ID:         newUUIDv7String(),
			RequestID:  id,
			ApproverID: actor.UserID,
			StepName:   stepName,
			Decision:   statusRejected,
			Note:       reason,
			ReviewedAt: now,
		}
		if err := u.arRepo.AddApproval(txCtx, approval); err != nil {
			return err
		}

		req.Status = statusRejected
		req.CurrentStep = stepCompleted
		req.FinalizedAt = &now
		req.Approvals = append(req.Approvals, *approval)

		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, req); err != nil {
			return err
		}
		result = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (u *arUsecase) DelegateRequest(ctx context.Context, id, delegateApproverID string) (*domain.AccessRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	delegateApproverID = strings.TrimSpace(delegateApproverID)
	if id == "" || delegateApproverID == "" {
		return nil, fmt.Errorf("%w: request id and delegateApproverId required", errs.ErrValidation)
	}
	if u.arPhase3Repo == nil || u.arRepo == nil || u.roleRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}
	var updatedReq *domain.AccessRequest
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		_, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
		if authErr != nil {
			return authErr
		}
		if !hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2", "iga:review:manage") {
			return errs.ErrForbidden
		}
		req, err := u.arRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		if err != nil {
			return err
		}
		if req == nil {
			return errs.ErrNotFound
		}
		_, delUserID, resErr := u.roleRepo.ResolveTenantMembership(txCtx, actor.TenantID, delegateApproverID)
		if resErr != nil {
			return fmt.Errorf("%w: delegate approver not found in tenant", errs.ErrNotFound)
		}
		if delUserID == "" {
			delUserID = delegateApproverID
		}
		if delUserID == req.UserID {
			return fmt.Errorf("%w: requester cannot be designated as own delegate (SOD-05)", errs.ErrSoDViolation)
		}
		ok, err := u.arPhase3Repo.SetDelegateApprover(txCtx, actor.TenantID, id, delUserID)
		if err != nil {
			return err
		}
		if !ok {
			return errs.ErrRequestAlreadyFinalized
		}
		updatedReq, err = u.arRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updatedReq, nil
}

func (u *arUsecase) ExpireOverdueJIT(ctx context.Context) (int64, error) {
	if u.arPhase3Repo == nil {
		return 0, nil
	}
	return u.arPhase3Repo.ExpireOverdueJITAssignments(ctx, time.Now().UTC())
}

func (u *arUsecase) authorizeDecisionInTx(
	txCtx context.Context,
	actor ctxutil.ActorContext,
	requestID string,
	isReject bool,
) (*domain.AccessRequest, *domain.Role, *domain.MemberAuthZState, string, bool, error) {
	req, err := u.arRepo.GetByIDInTenant(txCtx, actor.TenantID, requestID)
	if err != nil {
		return nil, nil, nil, "", false, err
	}
	if req == nil {
		if u.authZRepo != nil {
			if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
				return nil, nil, nil, "", false, authErr
			} else if !hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2") {
				return nil, nil, nil, "", false, fmt.Errorf("%w: missing required approval permission", errs.ErrForbidden)
			}
		}
		return nil, nil, nil, "", false, errs.ErrNotFound
	}
	if actor.UserID == req.UserID {
		return nil, nil, nil, "", false, fmt.Errorf("%w: requester cannot approve or reject own access request (SOD-05)", errs.ErrSoDViolation)
	}

	role, err := u.roleRepo.GetByID(txCtx, req.RoleID)
	if err != nil {
		return nil, nil, nil, "", false, err
	}
	if role == nil || role.TenantID != actor.TenantID {
		return nil, nil, nil, "", false, fmt.Errorf("%w: role not found in tenant", errs.ErrNotFound)
	}

	actorState, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, req.RequesterMembershipID)
	if authErr != nil {
		return nil, nil, nil, "", false, authErr
	}

	_, sodRequiresSec := evaluateSoDConflicts(txCtx, u.sodRepo, actor.TenantID, req.RequesterMembershipID, role.ID)
	isDelegate := req.DelegateApproverID != nil && *req.DelegateApproverID == actor.UserID

	if req.CurrentStep == stepL1Manager && !isReject {
		// Standard L1 or first stage of multi-stage L1->L2
		if !hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2") && !isDelegate {
			return nil, nil, nil, "", false, fmt.Errorf("%w: missing required approval permission", errs.ErrForbidden)
		}
		if (isPrivilegedJITRole(role) || sodRequiresSec) && u.arPhase3Repo != nil {
			// Advance L1 -> L2 when role is privileged (submitted with MultiStage) or SoD requires security approval.
			return req, role, actorState, stepL1Manager, true, nil
		}
		if isPrivilegedJITRole(role) || sodRequiresSec {
			stepName, err := validateDecisionAuthority(actor, permSet, role, true)
			return req, role, actorState, stepName, false, err
		}
		return req, role, actorState, stepL1Manager, false, nil
	}

	if req.CurrentStep == stepL2Security {
		for _, prev := range req.Approvals {
			if prev.StepName == stepL1Manager && prev.ApproverID == actor.UserID {
				return nil, nil, nil, "", false, fmt.Errorf("%w: L1 approver cannot also approve L2 security step", errs.ErrSoDViolation)
			}
		}
		stepName, err := validateDecisionAuthority(actor, permSet, role, true)
		return req, role, actorState, stepName, false, err
	}

	if isPrivilegedJITRole(role) || sodRequiresSec {
		stepName, err := validateDecisionAuthority(actor, permSet, role, true)
		return req, role, actorState, stepName, false, err
	}

	if !hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2") && !isDelegate {
		return nil, nil, nil, "", false, fmt.Errorf("%w: missing required approval permission", errs.ErrForbidden)
	}
	return req, role, actorState, stepL1Manager, false, nil
}

func validateDecisionAuthority(actor ctxutil.ActorContext, permSet map[string]struct{}, role *domain.Role, requireL2 bool) (string, error) {
	if requireL2 || isPrivilegedJITRole(role) {
		if !hasAnyPerm(permSet, "iga:request:approve_l2") {
			return "", fmt.Errorf("%w: missing required permission iga:request:approve_l2", errs.ErrForbidden)
		}
		if actor.MFAVerifiedAt == nil || time.Since(*actor.MFAVerifiedAt) > stepUpMFAMaxAge {
			return "", fmt.Errorf("%w: privileged JIT decision requires Step-Up MFA within 5 minutes", errs.ErrStepUpMFARequired)
		}
		if roleHasPlatformPermission(role.Permissions) && !domain.HasPlatformAuthority(permSet) {
			return "", fmt.Errorf("%w: platform authority required to approve platform-permission role", errs.ErrForbidden)
		}
		return stepL2Security, nil
	}

	if !hasAnyPerm(permSet, "iga:request:approve_l1", "iga:request:approve_l2") {
		return "", fmt.Errorf("%w: missing required approval permission", errs.ErrForbidden)
	}
	return stepL1Manager, nil
}

func isPrivilegedJITRole(role *domain.Role) bool {
	if role == nil {
		return false
	}
	return role.IsPrivileged || roleHasPlatformPermission(role.Permissions)
}

func roleHasPlatformPermission(perms []string) bool {
	for _, p := range perms {
		if domain.IsPlatformPermission(p) {
			return true
		}
	}
	return false
}

func isValidAccessRequestStatus(status string) bool {
	switch status {
	case "pending", "approved", "rejected", "expired", "revoked":
		return true
	default:
		return false
	}
}
