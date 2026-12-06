package handlers

import (
	"encoding/json"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"github.com/gofiber/fiber/v2"
)

type RoleHandler struct {
	roleUsecase domain.RoleUsecase
}

func NewRoleHandler(ru domain.RoleUsecase) *RoleHandler {
	return &RoleHandler{roleUsecase: ru}
}

func toRoleDTO(role domain.Role) dto.RoleResponse {
	perms := role.Permissions
	if perms == nil {
		perms = []string{}
	}
	return dto.RoleResponse{
		ID:          role.ID,
		Name:        role.Name,
		DisplayName: role.DisplayName,
		Description: role.Description,
		IsSystem:    role.IsSystem,
		TenantID:    role.TenantID,
		Permissions: perms,
		UserCount:   role.UserCount,
	}
}

// ListRoles godoc
// @Summary List roles in caller tenant
// @Description Return roles belonging to the authenticated caller tenant
// @Tags Roles & Permissions
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.RoleResponse}
// @Security BearerAuth
// @Router /roles [get]
func (h *RoleHandler) ListRoles(c *fiber.Ctx) error {
	roles, err := h.roleUsecase.ListRoles(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	roleDtos := make([]dto.RoleResponse, 0, len(roles))
	for _, role := range roles {
		roleDtos = append(roleDtos, toRoleDTO(role))
	}

	return httputil.WriteSuccessResponse(c, "Success", roleDtos, nil)
}

// GetRole godoc
// @Summary Get role by ID
// @Description Fetch role details and assigned permission codes within caller tenant
// @Tags Roles & Permissions
// @Produce json
// @Param id path string true "Role ID"
// @Success 200 {object} httputil.Response{data=dto.RoleResponse}
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /roles/{id} [get]
func (h *RoleHandler) GetRole(c *fiber.Ctx) error {
	roleID := c.Params("id")
	role, err := h.roleUsecase.GetRole(c.UserContext(), roleID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", toRoleDTO(*role), nil)
}

// CreateRole godoc
// @Summary Create custom role
// @Description Create a custom role in the caller tenant and assign initial permissions
// @Tags Roles & Permissions
// @Accept json
// @Produce json
// @Param request body dto.CreateRoleRequest true "Create role payload"
// @Success 201 {object} httputil.Response{data=dto.RoleResponse}
// @Failure 409 {object} httputil.Response
// @Security BearerAuth
// @Router /roles [post]
func (h *RoleHandler) CreateRole(c *fiber.Ctx) error {
	var req dto.CreateRoleRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	newRole, err := h.roleUsecase.CreateRole(c.UserContext(), domain.Role{
		Name:        req.Name,
		DisplayName: req.DisplayName,
		Description: req.Description,
		Permissions: req.Permissions,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "Role created successfully", toRoleDTO(*newRole), nil)
}

// UpdateRole godoc
// @Summary Update custom role
// @Description Update displayName, description, or permissions of a non-system role in caller tenant
// @Tags Roles & Permissions
// @Accept json
// @Produce json
// @Param id path string true "Role ID"
// @Param request body dto.UpdateRoleRequest true "Update role payload"
// @Success 200 {object} httputil.Response{data=dto.RoleResponse}
// @Failure 403 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /roles/{id} [patch]
func (h *RoleHandler) UpdateRole(c *fiber.Ctx) error {
	roleID := c.Params("id")
	var req dto.UpdateRoleRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(c.Body(), &raw)
	_, hasPerms := raw["permissions"]

	patch := domain.Role{Permissions: req.Permissions}
	if req.DisplayName != nil {
		patch.DisplayName = *req.DisplayName
	}
	if req.Description != nil {
		patch.Description = *req.Description
	}

	updated, err := h.roleUsecase.UpdateRole(c.UserContext(), roleID, patch, hasPerms)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Role updated successfully", toRoleDTO(*updated), nil)
}

// DeleteRole godoc
// @Summary Delete custom role
// @Description Delete a non-system role within the caller tenant
// @Tags Roles & Permissions
// @Produce json
// @Param id path string true "Role ID"
// @Success 200 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /roles/{id} [delete]
func (h *RoleHandler) DeleteRole(c *fiber.Ctx) error {
	roleID := c.Params("id")
	if err := h.roleUsecase.DeleteRole(c.UserContext(), roleID); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Role deleted successfully", nil, nil)
}

// ListPermissions godoc
// @Summary List catalog permissions
// @Description Return all baseline IAM permission definitions
// @Tags Roles & Permissions
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.PermissionResponse}
// @Security BearerAuth
// @Router /permissions [get]
func (h *RoleHandler) ListPermissions(c *fiber.Ctx) error {
	perms, err := h.roleUsecase.ListPermissions(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	permDtos := make([]dto.PermissionResponse, 0, len(perms))
	for _, perm := range perms {
		permDtos = append(permDtos, dto.PermissionResponse{
			ID:          perm.ID,
			Key:         perm.Code,
			Description: perm.Description,
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", permDtos, nil)
}

// AssignUserRole godoc
// @Summary Assign role to user/membership
// @Description Assign a role to a user ID or tenant membership ID in the caller tenant
// @Tags Roles & Permissions
// @Accept json
// @Produce json
// @Param id path string true "User ID or Membership ID"
// @Param request body dto.AssignRoleRequest true "Assign role payload"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /roles/assign/{id} [post]
func (h *RoleHandler) AssignUserRole(c *fiber.Ctx) error {
	userID := c.Params("id")
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var req dto.AssignRoleRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	err := h.roleUsecase.AssignRole(c.UserContext(), userID, req.RoleID, req.Operator)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Role assigned successfully", nil, nil)
}
