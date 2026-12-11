package domain

import (
	"context"
	"strings"
	"time"
)

type Role struct {
	ID           string
	Name         string
	DisplayName  string
	Description  string
	IsPrivileged bool
	IsSystem     bool
	TenantID     string
	Permissions  []string
	UserCount    int
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type Permission struct {
	ID          string
	Code        string
	Resource    string
	Action      string
	Description string
	CreatedAt   time.Time
}

type UserRole struct {
	ID           string
	UserID       string
	MembershipID string
	RoleID       string
	TenantID     string
	Source       string
	ExpiresAt    *time.Time
	AssignedBy   string
	CreatedAt    time.Time
}

type RoleRepository interface {
	GetByID(ctx context.Context, id string) (*Role, error)
	GetByName(ctx context.Context, name string) (*Role, error)
	GetByNameInTenant(ctx context.Context, tenantID, name string) (*Role, error)
	List(ctx context.Context, tenantID string) ([]Role, error)
	Store(ctx context.Context, role *Role) error
	Update(ctx context.Context, role *Role) error
	Delete(ctx context.Context, id string) error
	ResolveTenantMembership(ctx context.Context, tenantID, targetID string) (membershipID, userID string, err error)
	AssignRoleToUser(ctx context.Context, userRole *UserRole) error
	AssignRoleAndBumpMemberEpoch(ctx context.Context, userRole *UserRole) (newMemberVer int64, err error)
	RemoveRoleFromUser(ctx context.Context, userID, roleID string) error
	RemoveRoleAndBumpMemberEpoch(ctx context.Context, tenantID, targetID, roleID string) (membershipID, userID string, newMemberVer int64, err error)
	UpdateAndBumpTenantEpoch(ctx context.Context, role *Role) (newTenantVer, newRoleVer int64, err error)
	DeleteAndBumpTenantEpoch(ctx context.Context, tenantID, roleID string) (newTenantVer int64, err error)
	GetUserRoles(ctx context.Context, userID string) ([]Role, error)
}

// IsPlatformPermission reports whether a permission code governs platform-wide resources
// rather than tenant-scoped governance and cannot be delegated by regular tenant admins.
func IsPlatformPermission(code string) bool {
	c := strings.TrimSpace(code)
	if strings.HasPrefix(c, "platform:") {
		return true
	}
	switch c {
	case "tenant:killswitch:execute",
		"iam:service_client:read",
		"iam:service_client:manage",
		"iam:token:introspect":
		return true
	default:
		return false
	}
}

// HasPlatformAuthority reports whether an actor holds platform-level administrative authority.
func HasPlatformAuthority(perms map[string]struct{}) bool {
	for _, key := range []string{"platform:breakglass:execute", "tenant:killswitch:execute", "*"} {
		if _, ok := perms[key]; ok {
			return true
		}
	}
	return false
}

type PermissionRepository interface {
	List(ctx context.Context) ([]Permission, error)
	GetByRoleID(ctx context.Context, roleID string) ([]Permission, error)
	AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error
	ReplaceRolePermissions(ctx context.Context, roleID string, permissions []string) error
}

type RoleUsecase interface {
	ListRoles(ctx context.Context) ([]Role, error)
	GetRole(ctx context.Context, id string) (*Role, error)
	CreateRole(ctx context.Context, role Role) (*Role, error)
	UpdateRole(ctx context.Context, id string, role Role, replacePerms bool) (*Role, error)
	DeleteRole(ctx context.Context, id string) error
	ListPermissions(ctx context.Context) ([]Permission, error)
	AssignRole(ctx context.Context, userID, roleID, operator string) error
	RemoveRole(ctx context.Context, userID, roleID, operator string) error
}
