package usecases

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
	"github.com/google/uuid"
)

type UserUsecaseDeps struct {
	UserRepo     domain.UserRepository
	TenantRepo   domain.TenantRepository
	RoleRepo     domain.RoleRepository
	SessionRepo  domain.SessionRepository
	SessionStore domain.SessionStore
	AuthZRepo    domain.AuthZRepository
	AuthZCache   domain.AuthZCache
	AuditRepo    domain.AuditRepository
	UoW          domain.UnitOfWork
	EpochPub     *AuthZEpochPublisher
	KMS          security.KMSProvider
	BlindIdxKey  []byte
}

type userUsecase struct {
	userRepo     domain.UserRepository
	tenantRepo   domain.TenantRepository
	roleRepo     domain.RoleRepository
	sessionRepo  domain.SessionRepository
	sessionStore domain.SessionStore
	authZRepo    domain.AuthZRepository
	authZCache   domain.AuthZCache
	auditRepo    domain.AuditRepository
	uow          domain.UnitOfWork
	epochPub     *AuthZEpochPublisher
	kms          security.KMSProvider
	blindIdxKey  []byte
}

// NewUserUsecase creates a UserUsecase instance (retained for isolated tests).
func NewUserUsecase(ur domain.UserRepository, ar domain.AuditRepository) domain.UserUsecase {
	return &userUsecase{
		userRepo:  ur,
		auditRepo: ar,
	}
}

// NewUserUsecaseWithDeps creates a production-hardened, tenant-isolated UserUsecase.
func NewUserUsecaseWithDeps(d UserUsecaseDeps) domain.UserUsecase {
	return &userUsecase{
		userRepo:     d.UserRepo,
		tenantRepo:   d.TenantRepo,
		roleRepo:     d.RoleRepo,
		sessionRepo:  d.SessionRepo,
		sessionStore: d.SessionStore,
		authZRepo:    d.AuthZRepo,
		authZCache:   d.AuthZCache,
		auditRepo:    d.AuditRepo,
		uow:          d.UoW,
		epochPub:     d.EpochPub,
		kms:          d.KMS,
		blindIdxKey:  d.BlindIdxKey,
	}
}

func (u *userUsecase) FetchDirectories(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, int, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, 0, err
	}
	filter.TenantID = actor.TenantID
	if filter.Limit <= 0 {
		filter.Limit = 20
	} else if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	users, total, err := u.userRepo.List(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	for i := range users {
		u.populateDisplayEmail(ctx, &users[i])
	}
	return users, total, nil
}

func (u *userUsecase) GetPrincipal(ctx context.Context, id string) (*domain.IAMUser, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: user id required", errs.ErrBadRequest)
	}
	user, err := u.userRepo.GetByIDInTenant(ctx, actor.TenantID, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	u.populateDisplayEmail(ctx, user)
	return user, nil
}

func (u *userUsecase) EnrollPrincipal(ctx context.Context, name, email, role, department, _ string) (*domain.IAMUser, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}

	name = strings.TrimSpace(name)
	email = strings.ToLower(strings.TrimSpace(email))
	role = strings.TrimSpace(role)
	department = strings.TrimSpace(department)
	if name == "" || email == "" || department == "" {
		return nil, fmt.Errorf("%w: name, email, and department are required", errs.ErrBadRequest)
	}
	if parsed, parseErr := mail.ParseAddress(email); parseErr != nil || parsed.Address != email {
		return nil, fmt.Errorf("%w: valid email address is required", errs.ErrBadRequest)
	}

	blindIdx := email
	if len(u.blindIdxKey) > 0 {
		blindIdx = security.BlindIndex(u.blindIdxKey, email)
	}

	emailEnc := email
	dekRef := "local-kms:v1:pending"
	if u.kms != nil {
		dek, ref, kmsErr := u.kms.GenerateWrappedDEK(ctx)
		if kmsErr != nil {
			return nil, fmt.Errorf("%w: failed to provision user DEK: %v", errs.ErrServiceUnavailable, kmsErr)
		}
		enc, encErr := security.EncryptPII(dek, email)
		if encErr != nil {
			return nil, fmt.Errorf("%w: failed to encrypt email: %v", errs.ErrInternal, encErr)
		}
		emailEnc = enc
		dekRef = ref
	}

	userID := newUserUUIDv7()
	memID := newUserUUIDv7()
	cleanUsername := buildSafeUsername(name, userID)
	now := time.Now().UTC()

	newUser := &domain.IAMUser{
		ID:              userID,
		DefaultTenantID: actor.TenantID,
		TenantID:        actor.TenantID,
		Name:            name,
		Username:        cleanUsername,
		Email:           email,
		EmailBlindIdx:   blindIdx,
		EmailEnc:        emailEnc,
		UserDEKKMSRef:   dekRef,
		Role:            role,
		Status:          statusActive,
		KYCStatus:       kycPending,
		Department:      department,
		RiskScore:       15,
		MFAEnabled:      false,
		UserType:        "workforce",
		IsVerified:      true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	var newMemberVer int64
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		var actorPerms map[string]struct{}
		if u.authZRepo != nil {
			var authErr error
			_, actorPerms, authErr = lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
			if authErr != nil {
				return authErr
			}
			if !hasAnyPerm(actorPerms, "iam:member:manage") {
				return errs.ErrForbidden
			}
			if role != "" && !hasAnyPerm(actorPerms, "rbac:role:assign") {
				return errs.ErrForbidden
			}
		}

		existingUser, getErr := u.userRepo.GetByEmailBlindIdx(txCtx, blindIdx)
		if getErr != nil {
			return getErr
		}
		if existingUser != nil {
			return fmt.Errorf("%w: user with email already exists", errs.ErrConflict)
		}

		if storeErr := u.userRepo.Store(txCtx, newUser); storeErr != nil {
			return storeErr
		}

		if u.tenantRepo != nil {
			if memErr := u.tenantRepo.CreateMembership(txCtx, &domain.TenantMembership{
				ID:         memID,
				TenantID:   actor.TenantID,
				UserID:     newUser.ID,
				Status:     "active",
				Department: department,
			}); memErr != nil {
				return memErr
			}
		}

		if role != "" && u.roleRepo != nil {
			targetRole, rErr := u.roleRepo.GetByID(txCtx, role)
			if rErr != nil {
				return rErr
			}
			if targetRole == nil || targetRole.TenantID != actor.TenantID {
				targetRole, rErr = u.roleRepo.GetByNameInTenant(txCtx, actor.TenantID, role)
				if rErr != nil {
					return rErr
				}
			}
			if targetRole == nil || targetRole.TenantID != actor.TenantID {
				return fmt.Errorf("%w: role not found in tenant", errs.ErrNotFound)
			}
			if actorPerms != nil {
				if delErr := checkRoleDelegation(targetRole.Permissions, actorPerms); delErr != nil {
					return delErr
				}
			}
			newMemberVer, rErr = u.roleRepo.AssignRoleAndBumpMemberEpoch(txCtx, &domain.UserRole{
				ID:           newUserUUIDv7(),
				UserID:       newUser.ID,
				MembershipID: memID,
				RoleID:       targetRole.ID,
				TenantID:     actor.TenantID,
				Source:       "direct",
				AssignedBy:   actor.UserID,
				CreatedAt:    now,
			})
			if rErr != nil {
				return rErr
			}
			newUser.Role = targetRole.Name
		}

		return u.recordInternalAudit(txCtx, actor.TenantID, actor.UserID, "member.enrolled", newUser.ID, "INFO", map[string]any{
			"department": department,
			"role":       newUser.Role,
		})
	})
	if err != nil {
		return nil, err
	}

	if newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, newUser.ID, memID, newMemberVer)
	}
	return newUser, nil
}

func (u *userUsecase) PatchPrincipal(ctx context.Context, id string, status, kycStatus *string, riskScore *int, mfaEnabled *bool, _ string) (*domain.IAMUser, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: user id required", errs.ErrBadRequest)
	}
	if kycStatus != nil {
		return nil, fmt.Errorf("%w: kycStatus cannot be modified via directory endpoint; use PATCH /api/v1/users/{id}/kyc", errs.ErrForbidden)
	}
	if status != nil {
		switch *status {
		case "Active", "Suspended", "Banned", "Deactivated":
		default:
			return nil, fmt.Errorf("%w: invalid status (allowed: Active, Suspended, Banned, Deactivated)", errs.ErrBadRequest)
		}
	}

	var patchedUser *domain.IAMUser
	var memID string
	var newMemberVer int64
	var sessionsToRevoke []domain.Session

	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if u.authZRepo != nil {
			_, actorPerms, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
			if authErr != nil {
				return authErr
			}
			if !hasAnyPerm(actorPerms, "iam:member:manage") {
				return errs.ErrForbidden
			}
		}

		existingUser, getErr := u.userRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		if getErr != nil {
			return getErr
		}
		if existingUser == nil {
			return errs.ErrNotFound
		}

		changes := u.applyUserChanges(existingUser, status, riskScore, mfaEnabled)
		if len(changes) > 0 {
			if updErr := u.userRepo.Update(txCtx, existingUser); updErr != nil {
				return updErr
			}
		}

		if status != nil && u.tenantRepo != nil {
			tm, tmErr := u.tenantRepo.GetMembership(txCtx, actor.TenantID, existingUser.ID)
			if tmErr != nil {
				return tmErr
			}
			if tm != nil {
				memID = tm.ID
				mStatus := mapMemberStatus(*status)
				newMemberVer, tmErr = u.tenantRepo.UpdateMembershipStatusAndBumpEpoch(txCtx, tm.ID, mStatus, "")
				if tmErr != nil {
					return tmErr
				}
				if mStatus != "active" && u.sessionRepo != nil {
					if list, lErr := u.sessionRepo.ListByUserID(txCtx, existingUser.ID); lErr == nil {
						for _, s := range list {
							if s.TenantID == actor.TenantID && !s.IsRevoked {
								sessionsToRevoke = append(sessionsToRevoke, s)
							}
						}
					}
					if revErr := u.sessionRepo.RevokeByUserInTenant(txCtx, actor.TenantID, existingUser.ID); revErr != nil {
						return revErr
					}
				}
			}
		}

		if len(changes) > 0 {
			severity := u.determinePatchSeverity(status, riskScore)
			if aErr := u.recordInternalAudit(txCtx, actor.TenantID, actor.UserID, "member.updated", existingUser.ID, severity, map[string]any{
				"changes": changes,
			}); aErr != nil {
				return aErr
			}
		}
		patchedUser = existingUser
		return nil
	})
	if err != nil {
		return nil, err
	}

	if newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, patchedUser.ID, memID, newMemberVer)
	}
	u.revokeRedisSessions(ctx, sessionsToRevoke)
	u.populateDisplayEmail(ctx, patchedUser)
	return patchedUser, nil
}

func (u *userUsecase) DecommissionPrincipal(ctx context.Context, id, _ string) error {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: user id required", errs.ErrBadRequest)
	}
	if id == actor.UserID {
		return fmt.Errorf("%w: cannot decommission own account", errs.ErrConflict)
	}

	var memID string
	var newMemberVer int64
	var sessionsToRevoke []domain.Session
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if u.authZRepo != nil {
			_, actorPerms, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
			if authErr != nil {
				return authErr
			}
			if !hasAnyPerm(actorPerms, "iam:member:manage") {
				return errs.ErrForbidden
			}
		}

		existingUser, getErr := u.userRepo.GetByIDInTenant(txCtx, actor.TenantID, id)
		if getErr != nil {
			return getErr
		}
		if existingUser == nil {
			return errs.ErrNotFound
		}

		if u.tenantRepo != nil {
			tm, tmErr := u.tenantRepo.GetMembership(txCtx, actor.TenantID, existingUser.ID)
			if tmErr != nil {
				return tmErr
			}
			if tm != nil {
				memID = tm.ID
				newMemberVer, tmErr = u.tenantRepo.UpdateMembershipStatusAndBumpEpoch(txCtx, tm.ID, "offboarded", "")
				if tmErr != nil {
					return tmErr
				}
			}
		}

		if u.sessionRepo != nil {
			if list, lErr := u.sessionRepo.ListByUserID(txCtx, existingUser.ID); lErr == nil {
				for _, s := range list {
					if s.TenantID == actor.TenantID && !s.IsRevoked {
						sessionsToRevoke = append(sessionsToRevoke, s)
					}
				}
			}
			if revErr := u.sessionRepo.RevokeByUserInTenant(txCtx, actor.TenantID, existingUser.ID); revErr != nil {
				return revErr
			}
		}

		if existingUser.DefaultTenantID == actor.TenantID || u.tenantRepo == nil {
			existingUser.Status = "Deactivated"
			if uErr := u.userRepo.Update(txCtx, existingUser); uErr != nil {
				return uErr
			}
		}

		return u.recordInternalAudit(txCtx, actor.TenantID, actor.UserID, "member.decommissioned", existingUser.ID, "CRITICAL", map[string]any{
			"membership_id": memID,
		})
	})
	if err != nil {
		return err
	}

	if newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, id, memID, newMemberVer)
	}
	u.revokeRedisSessions(ctx, sessionsToRevoke)
	return nil
}

func (u *userUsecase) revokeRedisSessions(ctx context.Context, sessions []domain.Session) {
	if u.sessionStore == nil {
		return
	}
	seenFamily := make(map[string]struct{}, len(sessions))
	for _, s := range sessions {
		if s.AccessTokenHash != "" {
			_ = u.sessionStore.DeleteAccessSession(ctx, s.AccessTokenHash)
		}
		if s.FamilyID != "" {
			if _, ok := seenFamily[s.FamilyID]; !ok {
				seenFamily[s.FamilyID] = struct{}{}
				_ = u.sessionStore.RevokeFamily(ctx, s.FamilyID)
			}
		}
	}
}

func (u *userUsecase) ExportCSVStream(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	filter.TenantID = actor.TenantID
	filter.Limit = 200
	filter.Offset = 0
	users, _, err := u.userRepo.List(ctx, filter)
	if err != nil {
		return nil, err
	}
	for i := range users {
		u.populateDisplayEmail(ctx, &users[i])
	}
	return users, nil
}

func (u *userUsecase) applyUserChanges(user *domain.IAMUser, status *string, riskScore *int, mfaEnabled *bool) []string {
	var changes []string
	if status != nil && *status != user.Status {
		changes = append(changes, fmt.Sprintf("Status altered from '%s' to '%s'", user.Status, *status))
		user.Status = *status
	}
	if riskScore != nil && *riskScore != user.RiskScore {
		safeScore := *riskScore
		if safeScore < 0 {
			safeScore = 0
		} else if safeScore > 100 {
			safeScore = 100
		}
		changes = append(changes, fmt.Sprintf("Risk shifted from %d%% to %d%%", user.RiskScore, safeScore))
		user.RiskScore = safeScore
	}
	if mfaEnabled != nil && *mfaEnabled != user.MFAEnabled {
		changes = append(changes, fmt.Sprintf("MFA switch shifted to %v", *mfaEnabled))
		user.MFAEnabled = *mfaEnabled
	}
	return changes
}

func (u *userUsecase) determinePatchSeverity(status *string, riskScore *int) string {
	if status != nil && (*status == "Banned" || *status == "Deactivated") {
		return "CRITICAL"
	}
	if (riskScore != nil && *riskScore > 75) || status != nil {
		return "WARN"
	}
	return "INFO"
}

func (u *userUsecase) populateDisplayEmail(ctx context.Context, user *domain.IAMUser) {
	if user == nil || user.Email != "" {
		return
	}
	if u.kms == nil || user.EmailEnc == "" || user.UserDEKKMSRef == "" || user.UserDEKErasedAt != nil {
		return
	}
	dek, err := u.kms.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return
	}
	if pt, decErr := security.DecryptPII(dek, user.EmailEnc); decErr == nil {
		user.Email = pt
	}
}

func (u *userUsecase) recordInternalAudit(ctx context.Context, tenantID, actorID, action, target, severity string, details map[string]any) error {
	if u.auditRepo == nil {
		return nil
	}
	return u.auditRepo.Store(ctx, &domain.AuditLog{
		ID:             newUserUUIDv7(),
		TenantID:       tenantID,
		Timestamp:      time.Now().UTC(),
		ActorID:        actorID,
		ActorUsername:  actorID,
		Action:         action,
		TargetResource: target,
		Severity:       severity,
		Outcome:        "success",
		RedactedPayload: mustMarshalJSON(details),
	})
}

func mapMemberStatus(userStatus string) string {
	switch userStatus {
	case "Suspended":
		return "suspended"
	case "Banned", "Deactivated":
		return "offboarded"
	default:
		return "active"
	}
}

func buildSafeUsername(name, id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 20 {
			break
		}
	}
	base := b.String()
	if base == "" {
		base = "user"
	}
	suffix := id
	if len(suffix) > 8 {
		suffix = suffix[len(suffix)-8:]
	}
	return base + "_" + suffix
}

func newUserUUIDv7() string {
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.NewString()
}

func mustMarshalJSON(v any) string {
	if v == nil {
		return "{}"
	}
	raw, err := jsonMarshalHelper(v)
	if err != nil {
		return "{}"
	}
	return raw
}
