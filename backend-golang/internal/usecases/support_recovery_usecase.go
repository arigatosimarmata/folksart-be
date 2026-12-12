package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type SupportRecoveryUsecase struct {
	recRepo      domain.SupportRecoveryRepository
	userRepo     domain.UserRepository
	roleRepo     domain.RoleRepository
	authZRepo    domain.AuthZRepository
	sessionRepo  domain.SessionRepository
	sessionStore domain.SessionStore
	idemRepo     domain.IdempotencyRepository
	auditRepo    domain.AuditRepository
	uow          domain.UnitOfWork
}

func NewSupportRecoveryUsecase(
	recRepo domain.SupportRecoveryRepository,
	userRepo domain.UserRepository,
	roleRepo domain.RoleRepository,
	authZRepo domain.AuthZRepository,
	sessionRepo domain.SessionRepository,
	sessionStore domain.SessionStore,
	idemRepo domain.IdempotencyRepository,
	auditRepo domain.AuditRepository,
	uow domain.UnitOfWork,
) *SupportRecoveryUsecase {
	return &SupportRecoveryUsecase{
		recRepo:      recRepo,
		userRepo:     userRepo,
		roleRepo:     roleRepo,
		authZRepo:    authZRepo,
		sessionRepo:  sessionRepo,
		sessionStore: sessionStore,
		idemRepo:     idemRepo,
		auditRepo:    auditRepo,
		uow:          uow,
	}
}

func (u *SupportRecoveryUsecase) List(ctx context.Context) ([]domain.SupportRecoveryRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.authZRepo != nil {
		state, authErr := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, actor.TenantID, actor.UserID)
		if authErr != nil {
			return nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, authErr)
		}
		if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
			return nil, errs.ErrForbidden
		}
		if !hasAnyPerm(toPermSet(state.Permissions), "support:recovery:initiate", "support:recovery:approve") {
			return nil, fmt.Errorf("%w: missing required permission support:recovery:initiate or support:recovery:approve", errs.ErrForbidden)
		}
	}
	return u.recRepo.ListInTenant(ctx, actor.TenantID)
}

func (u *SupportRecoveryUsecase) Initiate(ctx context.Context, targetUserID, evidenceRef, reason string) (*domain.SupportRecoveryRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	evidenceRef = strings.TrimSpace(evidenceRef)
	reason = strings.TrimSpace(reason)
	if targetUserID == "" || evidenceRef == "" || reason == "" {
		return nil, fmt.Errorf("%w: targetUserId, evidenceRef, and reason are required", errs.ErrValidation)
	}
	if targetUserID == actor.UserID {
		return nil, fmt.Errorf("%w: cannot initiate support recovery for self", errs.ErrForbidden)
	}

	now := time.Now().UTC()
	req := &domain.SupportRecoveryRequest{
		ID:           newUUIDv7String(),
		TenantID:     actor.TenantID,
		TargetUserID: targetUserID,
		MakerAdminID: actor.UserID,
		EvidenceRef:  evidenceRef,
		Reason:       reason,
		Status:       "pending",
		CreatedAt:    now,
	}
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "support:recovery:initiate") {
			return fmt.Errorf("%w: missing required permission support:recovery:initiate", errs.ErrForbidden)
		}
		if u.roleRepo != nil {
			if _, _, err := u.roleRepo.ResolveTenantMembership(txCtx, actor.TenantID, targetUserID); err != nil {
				return err
			}
		}
		return u.recRepo.Create(txCtx, req)
	})
	if err != nil {
		return nil, err
	}
	return req, nil
}

func (u *SupportRecoveryUsecase) Approve(ctx context.Context, id, idempotencyKey string) (*domain.SupportRecoveryRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if actor.MFAVerifiedAt == nil || time.Since(*actor.MFAVerifiedAt) > stepUpMFAMaxAge {
		return nil, fmt.Errorf("%w: support recovery approval requires Step-Up MFA within 5 minutes", errs.ErrStepUpMFARequired)
	}
	id = strings.TrimSpace(id)
	idemKey := strings.TrimSpace(idempotencyKey)
	if id == "" || idemKey == "" {
		return nil, fmt.Errorf("%w: recovery request ID and Idempotency-Key are required", errs.ErrValidation)
	}

	idemScope := fmt.Sprintf("support:approve:%s:%s:%s", actor.TenantID, actor.UserID, id)
	reqHash := hashCanonicalParts("approve", id)
	now := time.Now().UTC()
	coolUntil := now.Add(24 * time.Hour)

	var (
		res      *domain.SupportRecoveryRequest
		sessions []domain.Session
		replayed bool
	)
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "support:recovery:approve") {
			return fmt.Errorf("%w: missing required permission support:recovery:approve", errs.ErrForbidden)
		}
		req, err := u.recRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		if err != nil {
			return err
		}
		if req == nil {
			return errs.ErrNotFound
		}
		if req.MakerAdminID == actor.UserID {
			return fmt.Errorf("%w: maker admin cannot approve own recovery request (SOD-01)", errs.ErrSoDViolation)
		}
		if req.TargetUserID == actor.UserID {
			return fmt.Errorf("%w: cannot approve recovery for self", errs.ErrForbidden)
		}
		if cached, idemErr := acquireIdempotencyInTx[domain.SupportRecoveryRequest](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
			return idemErr
		} else if cached != nil {
			replayed = true
			res = cached
			return nil
		}

		ok, err := u.recRepo.DecideConditional(txCtx, actor.TenantID, id, actor.UserID, "approved", now)
		if err != nil {
			return err
		}
		if !ok {
			return errs.ErrRequestAlreadyFinalized
		}

		if u.sessionRepo != nil {
			sessions, err = u.sessionRepo.ListByUserID(txCtx, req.TargetUserID)
			if err != nil {
				return err
			}
			if err := u.sessionRepo.RevokeAllByUserID(txCtx, req.TargetUserID); err != nil {
				return err
			}
		}
		if u.userRepo != nil {
			if err := u.userRepo.UpdateFailedAttempts(txCtx, req.TargetUserID, 0, nil); err != nil {
				return err
			}
			targetUser, err := u.userRepo.GetByID(txCtx, req.TargetUserID)
			if err != nil {
				return err
			}
			if targetUser != nil {
				targetUser.CoolingOffUntil = &coolUntil
				if targetUser.Status == "Banned" || targetUser.Status == "Suspended" {
					targetUser.Status = "Active"
				}
				_ = u.userRepo.UpdatePassword(txCtx, req.TargetUserID, targetUser.PasswordHash, &coolUntil)
			}
		}
		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       actor.TenantID,
				Timestamp:      now,
				ActorID:        actor.UserID,
				Action:         "support.recovery.approved",
				TargetResource: "iam_user:" + req.TargetUserID,
				Severity:       "CRITICAL",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"requestId":%q,"maker":%q,"checker":%q,"evidence":%q,"coolingOffHours":24}`,
					req.ID, req.MakerAdminID, actor.UserID, req.EvidenceRef,
				),
			})
		}

		chk := actor.UserID
		req.Status = "approved"
		req.CheckerAdminID = &chk
		req.DecidedAt = &now
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, req); err != nil {
			return err
		}
		res = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !replayed && u.sessionStore != nil {
		for _, s := range sessions {
			_ = u.sessionStore.RevokeFamily(ctx, s.FamilyID)
			_ = u.sessionStore.RemoveDeviceSlot(ctx, s.UserID, s.DeviceID)
		}
	}
	return res, nil
}

func (u *SupportRecoveryUsecase) Reject(ctx context.Context, id, idempotencyKey, reason string) (*domain.SupportRecoveryRequest, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	idemKey := strings.TrimSpace(idempotencyKey)
	if id == "" || idemKey == "" {
		return nil, fmt.Errorf("%w: recovery request ID and Idempotency-Key are required", errs.ErrValidation)
	}
	now := time.Now().UTC()
	var res *domain.SupportRecoveryRequest
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "support:recovery:approve") {
			return fmt.Errorf("%w: missing required permission support:recovery:approve", errs.ErrForbidden)
		}
		req, err := u.recRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		if err != nil {
			return err
		}
		if req == nil {
			return errs.ErrNotFound
		}
		if req.MakerAdminID == actor.UserID {
			return fmt.Errorf("%w: maker admin cannot decide own recovery request (SOD-01)", errs.ErrSoDViolation)
		}
		ok, err := u.recRepo.DecideConditional(txCtx, actor.TenantID, id, actor.UserID, "rejected", now)
		if err != nil {
			return err
		}
		if !ok {
			return errs.ErrRequestAlreadyFinalized
		}
		chk := actor.UserID
		req.Status = "rejected"
		req.CheckerAdminID = &chk
		req.DecidedAt = &now
		if reason != "" {
			req.Reason = reason
		}
		res = req
		return nil
	})
	return res, err
}
