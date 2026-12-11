package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"folksart-be/backend-golang/internal/validation"
	"github.com/gofiber/fiber/v2"
)

type UserHandler struct {
	userUsecase domain.UserUsecase
}

func NewUserHandler(uu domain.UserUsecase) *UserHandler {
	return &UserHandler{userUsecase: uu}
}

// ListUsers godoc
// @Summary List tenant directory users with filtering
// @Description Get a paginated list of users scoped to the authenticated actor's tenant
// @Tags Identity
// @Accept json
// @Produce json
// @Param search query string false "Search by name, username, or user ID"
// @Param role query string false "Filter by role name or ID"
// @Param status query string false "Filter by status (Active, Suspended, Banned, Deactivated)"
// @Param department query string false "Filter by department"
// @Param page query int false "Page number" default(1)
// @Param limit query int false "Page size (1..100)" default(20)
// @Success 200 {object} httputil.Response{data=[]dto.UserResponse}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /users [get]
func (h *UserHandler) ListUsers(c *fiber.Ctx) error {
	search := c.Query("search")
	role := c.Query("role")
	status := c.Query("status")
	department := c.Query("department")
	pageStr := c.Query("page", "1")
	limitStr := c.Query("limit", "20")

	page, err := strconv.Atoi(pageStr)
	if err != nil || page < 1 {
		page = 1
	}
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit < 1 {
		limit = 20
	} else if limit > 100 {
		limit = 100
	}
	offset := (page - 1) * limit

	filter := domain.UserFilter{
		Search:     search,
		Role:       role,
		Status:     status,
		Department: department,
		Limit:      limit,
		Offset:     offset,
	}

	users, total, err := h.userUsecase.FetchDirectories(c.UserContext(), filter)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	userDtos := make([]dto.UserResponse, 0, len(users))
	for _, u := range users {
		if uDto := toUserDTO(&u); uDto != nil {
			userDtos = append(userDtos, *uDto)
		}
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + limit - 1) / limit
	}

	return httputil.WriteSuccessResponse(c, "Success", userDtos, map[string]interface{}{
		"total": total,
		"page":  page,
		"limit": limit,
		"pages": totalPages,
	})
}

// GetUser godoc
// @Summary Get directory user by ID
// @Description Return a single user within the authenticated actor's tenant
// @Tags Identity
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} httputil.Response{data=dto.UserResponse}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /users/{id} [get]
func (h *UserHandler) GetUser(c *fiber.Ctx) error {
	userID := strings.TrimSpace(c.Params("id"))
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	user, err := h.userUsecase.GetPrincipal(c.UserContext(), userID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", toUserDTO(user), nil)
}

// EnrollUser godoc
// @Summary Enroll a new workforce principal
// @Description Create a new tenant-scoped workforce identity and optionally assign a role
// @Tags Identity
// @Accept json
// @Produce json
// @Param request body dto.EnrollUserRequest true "User Enrollment Data"
// @Success 201 {object} httputil.Response{data=dto.UserResponse}
// @Failure 400 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 409 {object} httputil.Response
// @Security BearerAuth
// @Router /users [post]
func (h *UserHandler) EnrollUser(c *fiber.Ctx) error {
	var req dto.EnrollUserRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	if validationErrors := validation.ValidateStruct(req); len(validationErrors) > 0 {
		return httputil.WriteValidationErrorResponse(c, validationErrors)
	}

	newUser, err := h.userUsecase.EnrollPrincipal(c.UserContext(), req.Name, req.Email, req.Role, req.Department, req.Operator)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteStatusSuccessResponse(c, http.StatusCreated, "User enrolled successfully", toUserDTO(newUser), nil)
}

// UpdateUser godoc
// @Summary Update principal attributes
// @Description Patch status, riskScore, or mfaEnabled of a tenant member (KYC updates require /users/{id}/kyc)
// @Tags Identity
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param request body dto.UpdateUserRequest true "Update Data"
// @Success 200 {object} httputil.Response{data=dto.UserResponse}
// @Failure 400 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /users/{id} [patch]
func (h *UserHandler) UpdateUser(c *fiber.Ctx) error {
	userID := strings.TrimSpace(c.Params("id"))
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var req dto.UpdateUserRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	patchedUser, err := h.userUsecase.PatchPrincipal(c.UserContext(), userID, req.Status, req.KYCStatus, req.RiskScore, req.MFAEnabled, req.Operator)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "User updated successfully", toUserDTO(patchedUser), nil)
}

// DeleteUser godoc
// @Summary Decommission principal
// @Description Soft-offboard a member from the active tenant directory and revoke tenant sessions
// @Tags Identity
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Failure 409 {object} httputil.Response
// @Security BearerAuth
// @Router /users/{id} [delete]
func (h *UserHandler) DeleteUser(c *fiber.Ctx) error {
	userID := strings.TrimSpace(c.Params("id"))
	if userID == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	if err := h.userUsecase.DecommissionPrincipal(c.UserContext(), userID, c.Query("operator")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "User deleted successfully", nil, nil)
}
