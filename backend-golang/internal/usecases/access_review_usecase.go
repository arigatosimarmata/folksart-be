package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type AccessReviewUsecase struct {
	reviewRepo domain.AccessReviewRepository
	roleRepo   domain.RoleRepository
	authZRepo  domain.AuthZRepository
	idemRepo   domain.IdempotencyRepository
	auditRepo  domain.AuditRepository
	epochPub   *AuthZEpochPublisher
	uow        domain.UnitOfWork
}

func NewAccessReviewUsecase(
	reviewRepo domain.AccessReviewRepository,
	roleRepo domain.RoleRepository,
	authZRepo domain.AuthZRepository,
	idemRepo domain.IdempotencyRepository,
	auditRepo domain.AuditRepository,
	epochPub *AuthZEpochPublisher,
	uow domain.UnitOfWork,
) *AccessReviewUsecase {
	return &AccessReviewUsecase{
		reviewRepo: reviewRepo,
		roleRepo:   roleRepo,
		authZRepo:  authZRepo,
		idemRepo:   idemRepo,
		auditRepo:  auditRepo,
		epochPub:   epochPub,
		uow:        uow,
	}
}

func (u *AccessReviewUsecase) List(ctx context.Context) ([]domain.AccessReview, error) {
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
		if !hasAnyPerm(toPermSet(state.Permissions), "iga:review:manage", "iga:review:certify") {
			return nil, fmt.Errorf("%w: missing required permission iga:review:manage or iga:review:certify", errs.ErrForbidden)
		}
	}
	return u.reviewRepo.ListInTenant(ctx, actor.TenantID)
}

func (u *AccessReviewUsecase) CreateCampaign(ctx context.Context, name string, dueDays int) (*domain.AccessReview, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: campaign name is required", errs.ErrValidation)
	}
	if dueDays <= 0 {
		dueDays = 14
	}
	now := time.Now().UTC()
	rev := &domain.AccessReview{
		ID:        newUUIDv7String(),
		TenantID:  actor.TenantID,
		Name:      name,
		Status:    "open",
		DueAt:     now.Add(time.Duration(dueDays) * 24 * time.Hour),
		CreatedAt: now,
	}
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "iga:review:manage") {
			return fmt.Errorf("%w: missing required permission iga:review:manage", errs.ErrForbidden)
		}
		return u.reviewRepo.CreateCampaignWithTenantRoles(txCtx, rev)
	})
	if err != nil {
		return nil, err
	}
	return u.reviewRepo.GetByIDInTenant(ctx, actor.TenantID, rev.ID)
}

func (u *AccessReviewUsecase) CertifyItem(ctx context.Context, reviewID, itemID, decision, idempotencyKey string) (*domain.AccessReview, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	reviewID = strings.TrimSpace(reviewID)
	itemID = strings.TrimSpace(itemID)
	decision = strings.ToLower(strings.TrimSpace(decision))
	idemKey := strings.TrimSpace(idempotencyKey)
	if reviewID == "" || itemID == "" || idemKey == "" {
		return nil, fmt.Errorf("%w: reviewId, itemId, and Idempotency-Key are required", errs.ErrValidation)
	}
	if decision != "keep" && decision != "revoke" {
		return nil, fmt.Errorf("%w: decision must be keep or revoke", errs.ErrValidation)
	}

	idemScope := fmt.Sprintf("iga:certify:%s:%s:%s", actor.TenantID, actor.UserID, itemID)
	reqHash := hashCanonicalParts(reviewID, itemID, decision)
	now := time.Now().UTC()

	var (
		res          *domain.AccessReview
		revokedMem   string
		revokedUser  string
		newMemberVer int64
		replayed     bool
	)
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		item, err := u.reviewRepo.GetItemInTenant(txCtx, actor.TenantID, reviewID, itemID)
		if err != nil {
			return err
		}
		if item == nil {
			return errs.ErrNotFound
		}
		if item.UserID == actor.UserID {
			return fmt.Errorf("%w: user cannot certify own role membership (SOD)", errs.ErrSoDViolation)
		}
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, item.MembershipID); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "iga:review:certify", "iga:review:manage") {
			return fmt.Errorf("%w: missing required permission iga:review:certify", errs.ErrForbidden)
		}

		if cached, idemErr := acquireIdempotencyInTx[domain.AccessReview](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
			return idemErr
		} else if cached != nil {
			replayed = true
			res = cached
			return nil
		}

		updated, err := u.reviewRepo.CertifyItemConditional(txCtx, reviewID, itemID, actor.UserID, decision, now)
		if err != nil {
			return err
		}
		if !updated {
			return errs.ErrRequestAlreadyFinalized
		}

		if decision == "revoke" && u.roleRepo != nil {
			memID, uid, ver, remErr := u.roleRepo.RemoveRoleAndBumpMemberEpoch(txCtx, actor.TenantID, item.UserID, item.RoleID)
			if remErr != nil {
				return remErr
			}
			revokedMem = memID
			revokedUser = uid
			newMemberVer = ver
		}
		_, _ = u.reviewRepo.CompleteCampaignIfAllDecided(txCtx, reviewID)

		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       actor.TenantID,
				Timestamp:      now,
				ActorID:        actor.UserID,
				Action:         "iga.access_review." + decision,
				TargetResource: "access_review_item:" + itemID,
				Severity:       "INFO",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"reviewId":%q,"itemId":%q,"targetUserId":%q,"roleId":%q,"decision":%q}`,
					reviewID, itemID, item.UserID, item.RoleID, decision,
				),
			})
		}

		rev, err := u.reviewRepo.GetByIDInTenant(txCtx, actor.TenantID, reviewID)
		if err != nil {
			return err
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, rev); err != nil {
			return err
		}
		res = rev
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !replayed && newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, revokedUser, revokedMem, newMemberVer)
	}
	return res, nil
}
