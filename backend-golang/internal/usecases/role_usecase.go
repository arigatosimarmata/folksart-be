package usecases

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

// RoleUsecaseDeps bundles repositories, transaction runner, and ADR-004 epoch invalidation ports.
type RoleUsecaseDeps struct {
	RoleRepo       domain.RoleRepository
	PermRepo       domain.PermissionRepository
	AuthZRepo      domain.AuthZRepository
	SoDRepo        domain.SoDRepository
	UoW            domain.UnitOfWork
	SessionStore   domain.SessionStore
	AuthZCache     domain.AuthZCache
	EpochPublisher *AuthZEpochPublisher
	OnFallback     func(dependency, reason string)
}

type roleUsecase struct {
	roleRepo  domain.RoleRepository
	permRepo  domain.PermissionRepository
	authZRepo domain.AuthZRepository
	sodRepo   domain.SoDRepository
	uow       domain.UnitOfWork
	epochPub  *AuthZEpochPublisher
}

// NewRoleUsecase creates a new RoleUsecase instance.
func NewRoleUsecase(rr domain.RoleRepository, pr domain.PermissionRepository) domain.RoleUsecase {
	return NewRoleUsecaseWithDeps(RoleUsecaseDeps{
		RoleRepo: rr,
		PermRepo: pr,
	})
}

// NewRoleUsecaseWithInvalidation creates a RoleUsecase wired with AuthZ epoch invalidation.
func NewRoleUsecaseWithInvalidation(rr domain.RoleRepository, pr domain.PermissionRepository, sessionStore domain.SessionStore, authZCache domain.AuthZCache) domain.RoleUsecase {
	return NewRoleUsecaseWithDeps(RoleUsecaseDeps{
		RoleRepo:     rr,
		PermRepo:     pr,
		SessionStore: sessionStore,
		AuthZCache:   authZCache,
	})
}

// NewRoleUsecaseWithDeps creates a RoleUsecase with explicit Unit of Work and authoritative Primary guards.
func NewRoleUsecaseWithDeps(d RoleUsecaseDeps) domain.RoleUsecase {
	pub := d.EpochPublisher
	if pub == nil && (d.SessionStore != nil || d.AuthZCache != nil) {
		pub = NewAuthZEpochPublisher(d.SessionStore, d.AuthZCache, d.OnFallback)
	}
	return &roleUsecase{
		roleRepo:  d.RoleRepo,
		permRepo:  d.PermRepo,
		authZRepo: d.AuthZRepo,
		sodRepo:   d.SoDRepo,
		uow:       d.UoW,
		epochPub:  pub,
	}
}

func resolveRoleTenant(ctx context.Context) (tenantID, actorID string, hasActor bool) {
	if actor, ok := ctxutil.GetActor(ctx); ok && strings.TrimSpace(actor.TenantID) != "" {
		return strings.TrimSpace(actor.TenantID), strings.TrimSpace(actor.UserID), true
	}
	return "default", "", false
}

func requireAuthActor(ctx context.Context) (ctxutil.ActorContext, error) {
	actor, ok := ctxutil.GetActor(ctx)
	if !ok || strings.TrimSpace(actor.TenantID) == "" || strings.TrimSpace(actor.UserID) == "" {
		return ctxutil.ActorContext{}, fmt.Errorf("%w: authenticated tenant actor required", errs.ErrUnauthorized)
	}
	actor.TenantID = strings.TrimSpace(actor.TenantID)
	actor.UserID = strings.TrimSpace(actor.UserID)
	return actor, nil
}

func newRoleUUID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return generateRandomID("role")
	}
	return id.String()
}

func toPermSet(perms []string) map[string]struct{} {
	set := make(map[string]struct{}, len(perms))
	for _, p := range perms {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}

func (u *roleUsecase) runTx(ctx context.Context, fn func(txCtx context.Context) error) error {
	if u.uow != nil {
		return u.uow.Execute(ctx, fn)
	}
	return fn(ctx)
}

func (u *roleUsecase) requireAuthoritativeActorInTx(
	txCtx context.Context,
	actor ctxutil.ActorContext,
	requiredPerm string,
	lockTenantForUpdate bool,
	targetMemID string,
) (*domain.MemberAuthZState, map[string]struct{}, error) {
	if u.authZRepo == nil {
		return nil, nil, fmt.Errorf("%w: authoritative authz repository unavailable", errs.ErrServiceUnavailable)
	}
	state, err := u.authZRepo.LockMemberAuthZStatePrimary(txCtx, actor.TenantID, actor.UserID, lockTenantForUpdate, targetMemID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
		return nil, nil, errs.ErrForbidden
	}
	if (actor.AuthZTenantVersion > 0 && state.TenantVersion < actor.AuthZTenantVersion) ||
		(actor.AuthZMemberVersion > 0 && state.MemberVersion < actor.AuthZMemberVersion) {
		return nil, nil, fmt.Errorf("%w: unconfirmed authz version during mutation", errs.ErrServiceUnavailable)
	}
	actorPerms := toPermSet(state.Permissions)
	if requiredPerm != "" && !bundleHasPermission(state.Permissions, requiredPerm) {
		return nil, nil, fmt.Errorf("%w: missing required permission %s", errs.ErrForbidden, requiredPerm)
	}
	return state, actorPerms, nil
}

func (u *roleUsecase) validateCatalogAndDelegation(
	txCtx context.Context,
	rawPerms []string,
	actorPerms map[string]struct{},
) ([]string, error) {
	if len(rawPerms) == 0 {
		return []string{}, nil
	}
	if u.permRepo == nil {
		return nil, fmt.Errorf("%w: permission catalog unavailable", errs.ErrServiceUnavailable)
	}
	catalog, err := u.permRepo.List(txCtx)
	if err != nil {
		return nil, fmt.Errorf("%w: load permission catalog: %v", errs.ErrServiceUnavailable, err)
	}
	byCode := make(map[string]string, len(catalog))
	byID := make(map[string]string, len(catalog))
	for _, perm := range catalog {
		byCode[perm.Code] = perm.Code
		if perm.ID != "" {
			byID[perm.ID] = perm.Code
		}
	}

	resolved := make([]string, 0, len(rawPerms))
	seen := make(map[string]struct{}, len(rawPerms))
	_, hasWildcard := actorPerms["*"]
	platformAdmin := domain.HasPlatformAuthority(actorPerms)

	for _, token := range rawPerms {
		trimmed := strings.TrimSpace(token)
		if trimmed == "" || trimmed == "*" {
			return nil, fmt.Errorf("%w: invalid permission %q", errs.ErrBadRequest, token)
		}
		code, ok := byCode[trimmed]
		if !ok {
			code, ok = byID[trimmed]
		}
		if !ok {
			return nil, fmt.Errorf("%w: permission %q is not in catalog", errs.ErrBadRequest, trimmed)
		}
		if domain.IsPlatformPermission(code) && !platformAdmin {
			return nil, fmt.Errorf("%w: platform permission %s requires platform authority", errs.ErrForbidden, code)
		}
		if !hasWildcard {
			if _, held := actorPerms[code]; !held {
				return nil, fmt.Errorf("%w: actor cannot delegate unheld permission %s", errs.ErrForbidden, code)
			}
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		resolved = append(resolved, strings.Clone(code))
	}
	sort.Strings(resolved)
	return resolved, nil
}

func checkRoleDelegation(rolePerms []string, actorPerms map[string]struct{}) error {
	_, hasWildcard := actorPerms["*"]
	platformAdmin := domain.HasPlatformAuthority(actorPerms)
	for _, perm := range rolePerms {
		code := strings.TrimSpace(perm)
		if code == "" {
			continue
		}
		if domain.IsPlatformPermission(code) && !platformAdmin {
			return fmt.Errorf("%w: platform permission %s requires platform authority", errs.ErrForbidden, code)
		}
		if !hasWildcard {
			if _, held := actorPerms[code]; !held {
				return fmt.Errorf("%w: actor lacks permission %s required by role", errs.ErrForbidden, code)
			}
		}
	}
	return nil
}

func (u *roleUsecase) ListRoles(ctx context.Context) ([]domain.Role, error) {
	if u.roleRepo == nil {
		return []domain.Role{}, nil
	}
	tenantID, _, _ := resolveRoleTenant(ctx)
	return u.roleRepo.List(ctx, tenantID)
}

func (u *roleUsecase) GetRole(ctx context.Context, id string) (*domain.Role, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: role id required", errs.ErrBadRequest)
	}
	role, err := u.roleRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return nil, errs.ErrNotFound
	}
	tenantID, _, hasActor := resolveRoleTenant(ctx)
	if hasActor && role.TenantID != "" && role.TenantID != tenantID {
		return nil, errs.ErrNotFound
	}
	return role, nil
}

func (u *roleUsecase) CreateRole(ctx context.Context, role domain.Role) (*domain.Role, error) {
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	role.Name = strings.Clone(strings.TrimSpace(role.Name))
	role.DisplayName = strings.Clone(strings.TrimSpace(role.DisplayName))
	role.Description = strings.Clone(role.Description)
	if role.DisplayName == "" {
		role.DisplayName = role.Name
	}
	if role.Name == "" || role.DisplayName == "" {
		return nil, fmt.Errorf("%w: role name is required", errs.ErrBadRequest)
	}

	// Enforce tenant isolation strictly from authenticated actor context.
	role.TenantID = strings.Clone(actor.TenantID)
	role.IsSystem = false
	role.ID = newRoleUUID()
	role.CreatedAt = time.Now().UTC()
	role.UpdatedAt = role.CreatedAt

	var canonicalPerms []string
	err = u.runTx(ctx, func(txCtx context.Context) error {
		_, actorPerms, authErr := u.requireAuthoritativeActorInTx(txCtx, actor, "rbac:role:manage", false, "")
		if authErr != nil {
			return authErr
		}
		var permErr error
		canonicalPerms, permErr = u.validateCatalogAndDelegation(txCtx, role.Permissions, actorPerms)
		if permErr != nil {
			return permErr
		}
		existing, getErr := u.roleRepo.GetByNameInTenant(txCtx, role.TenantID, role.Name)
		if getErr != nil {
			return getErr
		}
		if existing != nil {
			return fmt.Errorf("%w: role already exists", errs.ErrConflict)
		}
		role.Permissions = canonicalPerms
		if storeErr := u.roleRepo.Store(txCtx, &role); storeErr != nil {
			return storeErr
		}
		if len(canonicalPerms) > 0 {
			if repErr := u.permRepo.ReplaceRolePermissions(txCtx, role.ID, canonicalPerms); repErr != nil {
				return repErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (u *roleUsecase) UpdateRole(ctx context.Context, id string, patch domain.Role, replacePerms bool) (*domain.Role, error) {
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: role id required", errs.ErrBadRequest)
	}

	var updated *domain.Role
	var newTenantVer, newRoleVer int64
	err = u.runTx(ctx, func(txCtx context.Context) error {
		_, actorPerms, authErr := u.requireAuthoritativeActorInTx(txCtx, actor, "rbac:role:manage", true, "")
		if authErr != nil {
			return authErr
		}
		existing, getErr := u.roleRepo.GetByID(txCtx, id)
		if getErr != nil {
			return getErr
		}
		if existing == nil || existing.TenantID != actor.TenantID {
			return errs.ErrNotFound
		}
		if existing.IsSystem {
			return fmt.Errorf("%w: system roles cannot be modified", errs.ErrForbidden)
		}
		if delErr := checkRoleDelegation(existing.Permissions, actorPerms); delErr != nil {
			return delErr
		}

		if d := strings.TrimSpace(patch.DisplayName); d != "" {
			existing.DisplayName = strings.Clone(d)
		}
		if desc := strings.TrimSpace(patch.Description); desc != "" {
			existing.Description = strings.Clone(desc)
		}
		existing.UpdatedAt = time.Now().UTC()

		if replacePerms {
			canonicalPerms, permErr := u.validateCatalogAndDelegation(txCtx, patch.Permissions, actorPerms)
			if permErr != nil {
				return permErr
			}
			if repErr := u.permRepo.ReplaceRolePermissions(txCtx, existing.ID, canonicalPerms); repErr != nil {
				return repErr
			}
		}
		var bumpErr error
		newTenantVer, newRoleVer, bumpErr = u.roleRepo.UpdateAndBumpTenantEpoch(txCtx, existing)
		if bumpErr != nil {
			return bumpErr
		}
		updated, getErr = u.roleRepo.GetByID(txCtx, existing.ID)
		return getErr
	})
	if err != nil {
		return nil, err
	}
	u.epochPub.PublishTenantEpoch(ctx, actor.TenantID, id, newTenantVer, newRoleVer)
	return updated, nil
}

func (u *roleUsecase) DeleteRole(ctx context.Context, id string) error {
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: role id required", errs.ErrBadRequest)
	}

	var newTenantVer int64
	err = u.runTx(ctx, func(txCtx context.Context) error {
		_, actorPerms, authErr := u.requireAuthoritativeActorInTx(txCtx, actor, "rbac:role:manage", true, "")
		if authErr != nil {
			return authErr
		}
		existing, getErr := u.roleRepo.GetByID(txCtx, id)
		if getErr != nil {
			return getErr
		}
		if existing == nil || existing.TenantID != actor.TenantID {
			return errs.ErrNotFound
		}
		if existing.IsSystem {
			return fmt.Errorf("%w: system roles cannot be deleted", errs.ErrForbidden)
		}
		if delErr := checkRoleDelegation(existing.Permissions, actorPerms); delErr != nil {
			return delErr
		}
		var bumpErr error
		newTenantVer, bumpErr = u.roleRepo.DeleteAndBumpTenantEpoch(txCtx, actor.TenantID, existing.ID)
		return bumpErr
	})
	if err != nil {
		return err
	}
	u.epochPub.PublishTenantEpoch(ctx, actor.TenantID, id, newTenantVer, 0)
	return nil
}

func (u *roleUsecase) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	if u.permRepo == nil {
		return []domain.Permission{}, nil
	}
	all, err := u.permRepo.List(ctx)
	if err != nil {
		return nil, err
	}
	actor, hasActor := ctxutil.GetActor(ctx)
	if !hasActor || u.authZRepo == nil || actor.TenantID == "" || actor.UserID == "" {
		return all, nil
	}
	state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, actor.TenantID, actor.UserID)
	if err != nil || state == nil {
		return nil, fmt.Errorf("%w: cannot verify actor permission catalog scope", errs.ErrServiceUnavailable)
	}
	if domain.HasPlatformAuthority(toPermSet(state.Permissions)) {
		return all, nil
	}
	filtered := make([]domain.Permission, 0, len(all))
	for _, p := range all {
		if !domain.IsPlatformPermission(p.Code) {
			filtered = append(filtered, p)
		}
	}
	return filtered, nil
}

func (u *roleUsecase) AssignRole(ctx context.Context, userID, roleID, _ string) error {
	targetID := strings.TrimSpace(userID)
	roleID = strings.TrimSpace(roleID)
	if targetID == "" || roleID == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return err
	}

	var memID, resolvedUserID string
	var newMemberVer int64
	err = u.runTx(ctx, func(txCtx context.Context) error {
		var resErr error
		memID, resolvedUserID, resErr = u.roleRepo.ResolveTenantMembership(txCtx, actor.TenantID, targetID)
		if resErr != nil {
			return resErr
		}
		if strings.TrimSpace(resolvedUserID) == "" {
			resolvedUserID = targetID
		}

		_, actorPerms, authErr := u.requireAuthoritativeActorInTx(txCtx, actor, "rbac:role:assign", false, memID)
		if authErr != nil {
			return authErr
		}

		role, getErr := u.roleRepo.GetByID(txCtx, roleID)
		if getErr != nil {
			return getErr
		}
		if role == nil || role.TenantID != actor.TenantID {
			return errs.ErrNotFound
		}
		if delErr := checkRoleDelegation(role.Permissions, actorPerms); delErr != nil {
			return delErr
		}
		if blockErr, _ := evaluateSoDConflicts(txCtx, u.sodRepo, actor.TenantID, memID, roleID); blockErr != nil {
			return blockErr
		}

		userRole := &domain.UserRole{
			ID:           newRoleUUID(),
			UserID:       strings.Clone(resolvedUserID),
			MembershipID: strings.Clone(memID),
			RoleID:       strings.Clone(roleID),
			TenantID:     strings.Clone(actor.TenantID),
			Source:       "direct",
			// AssignedBy is always derived strictly from the authenticated actor, ignoring payload operator.
			AssignedBy: strings.Clone(actor.UserID),
			CreatedAt:  time.Now().UTC(),
		}
		var bumpErr error
		newMemberVer, bumpErr = u.roleRepo.AssignRoleAndBumpMemberEpoch(txCtx, userRole)
		return bumpErr
	})
	if err != nil {
		return err
	}
	u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, resolvedUserID, memID, newMemberVer)
	return nil
}

func (u *roleUsecase) RemoveRole(ctx context.Context, userID, roleID, _ string) error {
	targetID := strings.TrimSpace(userID)
	roleID = strings.TrimSpace(roleID)
	if targetID == "" || roleID == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return err
	}

	var memID, resolvedUserID string
	var newMemberVer int64
	err = u.runTx(ctx, func(txCtx context.Context) error {
		var resErr error
		memID, resolvedUserID, resErr = u.roleRepo.ResolveTenantMembership(txCtx, actor.TenantID, targetID)
		if resErr != nil {
			return resErr
		}
		if strings.TrimSpace(resolvedUserID) == "" {
			resolvedUserID = targetID
		}

		_, actorPerms, authErr := u.requireAuthoritativeActorInTx(txCtx, actor, "rbac:role:assign", false, memID)
		if authErr != nil {
			return authErr
		}

		role, getErr := u.roleRepo.GetByID(txCtx, roleID)
		if getErr != nil {
			return getErr
		}
		if role == nil || role.TenantID != actor.TenantID {
			return errs.ErrNotFound
		}
		if delErr := checkRoleDelegation(role.Permissions, actorPerms); delErr != nil {
			return delErr
		}
		if blockErr, _ := evaluateSoDConflicts(txCtx, u.sodRepo, actor.TenantID, memID, roleID); blockErr != nil {
			return blockErr
		}

		var remErr error
		memID, resolvedUserID, newMemberVer, remErr = u.roleRepo.RemoveRoleAndBumpMemberEpoch(txCtx, actor.TenantID, targetID, roleID)
		return remErr
	})
	if err != nil {
		return err
	}
	u.epochPub.PublishMemberEpoch(ctx, actor.TenantID, resolvedUserID, memID, newMemberVer)
	return nil
}
