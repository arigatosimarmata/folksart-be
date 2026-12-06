package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type roleUsecase struct {
	roleRepo     domain.RoleRepository
	permRepo     domain.PermissionRepository
	sessionStore domain.SessionStore
	authZCache   domain.AuthZCache
}

// NewRoleUsecase creates a new RoleUsecase instance.
func NewRoleUsecase(rr domain.RoleRepository, pr domain.PermissionRepository) domain.RoleUsecase {
	return &roleUsecase{
		roleRepo: rr,
		permRepo: pr,
	}
}

// NewRoleUsecaseWithInvalidation creates a RoleUsecase wired with AuthZ epoch invalidation.
func NewRoleUsecaseWithInvalidation(rr domain.RoleRepository, pr domain.PermissionRepository, sessionStore domain.SessionStore, authZCache domain.AuthZCache) domain.RoleUsecase {
	return &roleUsecase{
		roleRepo:     rr,
		permRepo:     pr,
		sessionStore: sessionStore,
		authZCache:   authZCache,
	}
}

func resolveRoleTenant(ctx context.Context) (tenantID, actorID string, hasActor bool) {
	if actor, ok := ctxutil.GetActor(ctx); ok && actor.TenantID != "" {
		return actor.TenantID, actor.UserID, true
	}
	return "default", "", false
}

func newRoleUUID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return generateRandomID("role")
	}
	return id.String()
}

func (u *roleUsecase) bumpTenantAuthZ(ctx context.Context, tenantID, roleID string) {
	var newVer int64 = 1
	if u.sessionStore != nil && tenantID != "" {
		tVer, _, _, err := u.sessionStore.GetEpochVersions(ctx, tenantID, "", nil)
		if err == nil {
			newVer = tVer + 1
		}
		_ = u.sessionStore.SetTenantEpoch(ctx, tenantID, newVer)
	}
	if u.authZCache != nil {
		_ = u.authZCache.PublishInvalidation(ctx, domain.InvalidationEvent{
			Type:    "role_bump",
			ID:      roleID,
			Version: newVer,
		})
	}
}

func (u *roleUsecase) ListRoles(ctx context.Context) ([]domain.Role, error) {
	if u.roleRepo == nil {
		return []domain.Role{}, nil
	}
	tenantID, _, hasActor := resolveRoleTenant(ctx)
	if !hasActor {
		tenantID = "default"
	}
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
	role.Name = strings.TrimSpace(role.Name)
	role.DisplayName = strings.TrimSpace(role.DisplayName)
	if role.DisplayName == "" {
		role.DisplayName = role.Name
	}
	if role.Name == "" || role.DisplayName == "" {
		return nil, fmt.Errorf("%w: role name is required", errs.ErrBadRequest)
	}

	tenantID, _, _ := resolveRoleTenant(ctx)
	if role.TenantID == "" {
		role.TenantID = tenantID
	}

	existing, err := u.roleRepo.GetByNameInTenant(ctx, role.TenantID, role.Name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("%w: role already exists", errs.ErrConflict)
	}

	role.ID = newRoleUUID()
	role.CreatedAt = time.Now().UTC()
	role.UpdatedAt = role.CreatedAt

	if err := u.roleRepo.Store(ctx, &role); err != nil {
		return nil, err
	}

	if u.permRepo != nil && len(role.Permissions) > 0 {
		if err := u.permRepo.ReplaceRolePermissions(ctx, role.ID, role.Permissions); err != nil {
			return nil, fmt.Errorf("%w: %v", errs.ErrBadRequest, err)
		}
	}

	return &role, nil
}

func (u *roleUsecase) UpdateRole(ctx context.Context, id string, patch domain.Role, replacePerms bool) (*domain.Role, error) {
	existing, err := u.GetRole(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing.IsSystem {
		return nil, fmt.Errorf("%w: system roles cannot be modified", errs.ErrForbidden)
	}

	if d := strings.TrimSpace(patch.DisplayName); d != "" {
		existing.DisplayName = d
	}
	if desc := strings.TrimSpace(patch.Description); desc != "" {
		existing.Description = desc
	}
	existing.UpdatedAt = time.Now().UTC()

	if err := u.roleRepo.Update(ctx, existing); err != nil {
		return nil, err
	}
	if replacePerms && u.permRepo != nil {
		if err := u.permRepo.ReplaceRolePermissions(ctx, existing.ID, patch.Permissions); err != nil {
			return nil, fmt.Errorf("%w: %v", errs.ErrBadRequest, err)
		}
	}

	u.bumpTenantAuthZ(ctx, existing.TenantID, existing.ID)
	return u.roleRepo.GetByID(ctx, existing.ID)
}

func (u *roleUsecase) DeleteRole(ctx context.Context, id string) error {
	existing, err := u.GetRole(ctx, id)
	if err != nil {
		return err
	}
	if existing.IsSystem {
		return fmt.Errorf("%w: system roles cannot be deleted", errs.ErrForbidden)
	}
	if err := u.roleRepo.Delete(ctx, existing.ID); err != nil {
		return err
	}
	u.bumpTenantAuthZ(ctx, existing.TenantID, existing.ID)
	return nil
}

func (u *roleUsecase) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	if u.permRepo == nil {
		return []domain.Permission{}, nil
	}
	return u.permRepo.List(ctx)
}

func (u *roleUsecase) AssignRole(ctx context.Context, userID, roleID, operator string) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(roleID) == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}
	tenantID, actorID, hasActor := resolveRoleTenant(ctx)
	if hasActor {
		role, err := u.GetRole(ctx, roleID)
		if err != nil {
			return err
		}
		_ = role
	}
	if strings.TrimSpace(operator) == "" {
		operator = actorID
	}
	if strings.TrimSpace(operator) == "" {
		operator = "system"
	}

	userRole := &domain.UserRole{
		ID:         newRoleUUID(),
		UserID:     userID,
		RoleID:     roleID,
		TenantID:   tenantID,
		Source:     "direct",
		AssignedBy: operator,
		CreatedAt:  time.Now().UTC(),
	}

	if err := u.roleRepo.AssignRoleToUser(ctx, userRole); err != nil {
		return err
	}
	if u.sessionStore != nil && tenantID != "" {
		_, mVer, _, err := u.sessionStore.GetEpochVersions(ctx, tenantID, tenantID+":"+userID, nil)
		var nextVer int64 = 2
		if err == nil {
			nextVer = mVer + 1
		}
		_ = u.sessionStore.SetMemberEpoch(ctx, tenantID+":"+userID, nextVer)
		_ = u.sessionStore.SetMemberEpoch(ctx, userID, nextVer)
		if u.authZCache != nil {
			_ = u.authZCache.PublishInvalidation(ctx, domain.InvalidationEvent{Type: "member_bump", ID: userID, Version: nextVer})
		}
	}
	return nil
}

func (u *roleUsecase) RemoveRole(ctx context.Context, userID, roleID, operator string) error {
	if userID == "" || roleID == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}
	return u.roleRepo.RemoveRoleFromUser(ctx, userID, roleID)
}
