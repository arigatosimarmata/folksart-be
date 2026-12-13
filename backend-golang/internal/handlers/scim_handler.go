package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type SCIMHandler struct {
	uc *usecases.SCIMUsecase
}

func NewSCIMHandler(uc *usecases.SCIMUsecase) *SCIMHandler {
	return &SCIMHandler{uc: uc}
}

func (h *SCIMHandler) auth(c *fiber.Ctx) (string, error) {
	authHeader := c.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		return "", errs.ErrUnauthorized
	}
	tok := strings.TrimSpace(authHeader[7:])
	return h.uc.AuthenticateSCIM(c.UserContext(), tok, c.IP())
}

func writeSCIMError(c *fiber.Ctx, err error) error {
	appErr := errs.Resolve(err)
	return c.Status(appErr.StatusCode).JSON(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  strconv.Itoa(appErr.StatusCode),
		"detail":  appErr.Message,
	})
}

// ListUsers godoc
// @Summary SCIM 2.0 list tenant users
// @Description List workforce users via SCIM 2.0 protocol (served at root /scim/v2/Users; requires scoped SCIM Bearer + IP allowlist)
// @Tags SCIM
// @Produce json
// @Param startIndex query int false "1-based start index"
// @Param count query int false "Page size"
// @Success 200 {object} map[string]interface{}
// @Security BearerAuth
// @Router /scim/v2/Users [get]
func (h *SCIMHandler) ListUsers(c *fiber.Ctx) error {
	tenantID, err := h.auth(c)
	if err != nil {
		return writeSCIMError(c, err)
	}
	startIdx, _ := strconv.Atoi(c.Query("startIndex", "1"))
	count, _ := strconv.Atoi(c.Query("count", "50"))
	res, err := h.uc.ListUsers(c.UserContext(), tenantID, startIdx, count)
	if err != nil {
		return writeSCIMError(c, err)
	}
	return c.Status(http.StatusOK).JSON(res)
}

// GetUser godoc
// @Summary SCIM 2.0 get tenant user
// @Description Retrieve a workforce user via SCIM 2.0 (served at root /scim/v2/Users/{id})
// @Tags SCIM
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} map[string]interface{}
// @Security BearerAuth
// @Router /scim/v2/Users/{id} [get]
func (h *SCIMHandler) GetUser(c *fiber.Ctx) error {
	tenantID, err := h.auth(c)
	if err != nil {
		return writeSCIMError(c, err)
	}
	res, err := h.uc.GetUser(c.UserContext(), tenantID, c.Params("id"))
	if err != nil {
		return writeSCIMError(c, err)
	}
	return c.Status(http.StatusOK).JSON(res)
}

// CreateUser godoc
// @Summary SCIM 2.0 provision workforce user
// @Description Create/provision a workforce user via SCIM 2.0 (served at root /scim/v2/Users)
// @Tags SCIM
// @Accept json
// @Produce json
// @Success 201 {object} map[string]interface{}
// @Security BearerAuth
// @Router /scim/v2/Users [post]
func (h *SCIMHandler) CreateUser(c *fiber.Ctx) error {
	tenantID, err := h.auth(c)
	if err != nil {
		return writeSCIMError(c, err)
	}
	var req struct {
		UserName    string   `json:"userName"`
		DisplayName string   `json:"displayName"`
		Department  string   `json:"department"`
		Active      *bool    `json:"active"`
		Roles       []string `json:"roles"`
		Emails      []struct {
			Value string `json:"value"`
		} `json:"emails"`
	}
	if err := c.BodyParser(&req); err != nil {
		return writeSCIMError(c, errs.ErrBadRequest)
	}
	email := req.UserName
	if email == "" && len(req.Emails) > 0 {
		email = req.Emails[0].Value
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	res, err := h.uc.CreateUser(c.UserContext(), tenantID, email, req.DisplayName, req.Department, active, req.Roles)
	if err != nil {
		return writeSCIMError(c, err)
	}
	return c.Status(http.StatusCreated).JSON(res)
}

// UpdateUser godoc
// @Summary SCIM 2.0 replace workforce user
// @Description Update user displayName, department, or active state via SCIM 2.0 (served at root /scim/v2/Users/{id})
// @Tags SCIM
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} map[string]interface{}
// @Security BearerAuth
// @Router /scim/v2/Users/{id} [put]
func (h *SCIMHandler) UpdateUser(c *fiber.Ctx) error {
	tenantID, err := h.auth(c)
	if err != nil {
		return writeSCIMError(c, err)
	}
	var req struct {
		DisplayName string `json:"displayName"`
		Department  string `json:"department"`
		Active      *bool  `json:"active"`
		OffboardAll bool   `json:"offboardAll"`
	}
	if err := c.BodyParser(&req); err != nil {
		return writeSCIMError(c, errs.ErrBadRequest)
	}
	res, err := h.uc.PatchOrPutUser(c.UserContext(), tenantID, c.Params("id"), req.Active, req.DisplayName, req.Department, req.OffboardAll)
	if err != nil {
		return writeSCIMError(c, err)
	}
	return c.Status(http.StatusOK).JSON(res)
}

// PatchUser godoc
// @Summary SCIM 2.0 patch or deactivate workforce user
// @Description Apply SCIM 2.0 PATCH operations (e.g. active=false deprovisioning) (served at root /scim/v2/Users/{id})
// @Tags SCIM
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Success 200 {object} map[string]interface{}
// @Security BearerAuth
// @Router /scim/v2/Users/{id} [patch]
func (h *SCIMHandler) PatchUser(c *fiber.Ctx) error {
	tenantID, err := h.auth(c)
	if err != nil {
		return writeSCIMError(c, err)
	}
	var req struct {
		Active      *bool  `json:"active"`
		DisplayName string `json:"displayName"`
		Department  string `json:"department"`
		OffboardAll bool   `json:"offboardAll"`
		Operations  []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		} `json:"Operations"`
	}
	if err := c.BodyParser(&req); err != nil {
		return writeSCIMError(c, errs.ErrBadRequest)
	}
	active := req.Active
	displayName := req.DisplayName
	department := req.Department
	for _, op := range req.Operations {
		switch strings.ToLower(strings.TrimSpace(op.Path)) {
		case "active":
			if b, ok := op.Value.(bool); ok {
				active = &b
			}
		case "displayname":
			if s, ok := op.Value.(string); ok {
				displayName = s
			}
		case "department":
			if s, ok := op.Value.(string); ok {
				department = s
			}
		default:
			if m, ok := op.Value.(map[string]any); ok {
				if b, ok := m["active"].(bool); ok {
					active = &b
				}
				if s, ok := m["displayName"].(string); ok {
					displayName = s
				}
			}
		}
	}
	res, err := h.uc.PatchOrPutUser(c.UserContext(), tenantID, c.Params("id"), active, displayName, department, req.OffboardAll)
	if err != nil {
		return writeSCIMError(c, err)
	}
	return c.Status(http.StatusOK).JSON(res)
}
