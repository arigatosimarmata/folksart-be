package dto

type RoleResponse struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName,omitempty"`
	Description string   `json:"description"`
	IsSystem    bool     `json:"isSystem"`
	TenantID    string   `json:"tenantId,omitempty"`
	Permissions []string `json:"permissions"`
	UserCount   int      `json:"userCount"`
}

type CreateRoleRequest struct {
	Name        string   `json:"name" validate:"required"`
	DisplayName string   `json:"displayName"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
}

type UpdateRoleRequest struct {
	DisplayName *string  `json:"displayName"`
	Description *string  `json:"description"`
	Permissions []string `json:"permissions"`
	HasPerms    bool     `json:"-"`
}

type PermissionResponse struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Description string `json:"description"`
}

type AssignRoleRequest struct {
	RoleID   string `json:"roleId" validate:"required"`
	Operator string `json:"operator"`
	Source   string `json:"source"`
}
