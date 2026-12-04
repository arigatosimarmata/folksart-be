package usecases

import (
	"context"
	"fmt"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type roleUsecase struct {
	roleRepo domain.RoleRepository
	permRepo domain.PermissionRepository
}

// NewRoleUsecase creates a new RoleUsecase instance
func NewRoleUsecase(rr domain.RoleRepository, pr domain.PermissionRepository) domain.RoleUsecase {
	return &roleUsecase{
		roleRepo: rr,
		permRepo: pr,
	}
}

func (u *roleUsecase) ListRoles(ctx context.Context) ([]domain.Role, error) {
	if u.roleRepo == nil {
		return []domain.Role{}, nil
	}
	return u.roleRepo.List(ctx, "default")
}

func (u *roleUsecase) CreateRole(ctx context.Context, role domain.Role) (*domain.Role, error) {
	if role.Name == "" || role.DisplayName == "" {
		return nil, fmt.Errorf("%w: role name and display name required", errs.ErrBadRequest)
	}

	existing, err := u.roleRepo.GetByName(ctx, role.Name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, fmt.Errorf("%w: role already exists", errs.ErrConflict)
	}

	role.ID = generateRandomID("role")
	role.CreatedAt = time.Now()
	role.UpdatedAt = time.Now()

	if err := u.roleRepo.Store(ctx, &role); err != nil {
		return nil, err
	}

	if u.permRepo != nil {
		for _, permID := range role.Permissions {
			_ = u.permRepo.AssignPermissionToRole(ctx, role.ID, permID)
		}
	}

	return &role, nil
}

func (u *roleUsecase) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	if u.permRepo == nil {
		return []domain.Permission{}, nil
	}
	return u.permRepo.List(ctx)
}

func (u *roleUsecase) AssignRole(ctx context.Context, userID, roleID, operator string) error {
	if userID == "" || roleID == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}

	userRole := &domain.UserRole{
		ID:         generateRandomID("ur"),
		UserID:     userID,
		RoleID:     roleID,
		TenantID:   "default",
		AssignedBy: operator,
		CreatedAt:  time.Now(),
	}

	return u.roleRepo.AssignRoleToUser(ctx, userRole)
}

func (u *roleUsecase) RemoveRole(ctx context.Context, userID, roleID, operator string) error {
	if userID == "" || roleID == "" {
		return fmt.Errorf("%w: userID and roleID required", errs.ErrBadRequest)
	}
	return u.roleRepo.RemoveRoleFromUser(ctx, userID, roleID)
}
