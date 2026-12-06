package handlers

import (
	"encoding/json"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type TenantHandler struct {
	uc *usecases.TenantUsecase
}

func NewTenantHandler(uc *usecases.TenantUsecase) *TenantHandler {
	return &TenantHandler{uc: uc}
}

// Create godoc
// @Summary Create tenant
// @Description Onboard a new tenant (requires platform kill-switch permission)
// @Tags Tenants
// @Accept json
// @Produce json
// @Param request body dto.CreateTenantRequest true "Tenant payload"
// @Success 201 {object} httputil.Response{data=dto.TenantResponse}
// @Failure 409 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants [post]
func (h *TenantHandler) Create(c *fiber.Ctx) error {
	var req dto.CreateTenantRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	t, err := h.uc.CreateTenant(c.UserContext(), req.Slug, req.Name, req.DataRegion, req.SecurityPolicy)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "Tenant onboarded", toTenantDTO(*t), nil)
}

// Get godoc
// @Summary Get tenant detail
// @Description Retrieve a tenant profile and security policy
// @Tags Tenants
// @Produce json
// @Param tid path string true "Tenant ID"
// @Success 200 {object} httputil.Response{data=dto.TenantResponse}
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants/{tid} [get]
func (h *TenantHandler) Get(c *fiber.Ctx) error {
	t, err := h.uc.GetTenant(c.UserContext(), c.Params("tid"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", toTenantDTO(*t), nil)
}

// List godoc
// @Summary List tenants
// @Description List onboarded tenants (optionally including purging tenants)
// @Tags Tenants
// @Produce json
// @Param includeDeleted query bool false "Include purging tenants"
// @Success 200 {object} httputil.Response{data=[]dto.TenantResponse}
// @Security BearerAuth
// @Router /tenants [get]
func (h *TenantHandler) List(c *fiber.Ctx) error {
	list, err := h.uc.ListTenants(c.UserContext(), c.QueryBool("includeDeleted", false))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]dto.TenantResponse, 0, len(list))
	for _, t := range list {
		out = append(out, toTenantDTO(t))
	}
	return httputil.WriteSuccessResponse(c, "Tenants", out, nil)
}

// Update godoc
// @Summary Update tenant profile
// @Description Update tenant name or data residency region
// @Tags Tenants
// @Accept json
// @Produce json
// @Param tid path string true "Tenant ID"
// @Param request body dto.UpdateTenantRequest true "Tenant update payload"
// @Success 200 {object} httputil.Response{data=dto.TenantResponse}
// @Security BearerAuth
// @Router /tenants/{tid} [patch]
func (h *TenantHandler) Update(c *fiber.Ctx) error {
	var req dto.UpdateTenantRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	t, err := h.uc.UpdateTenant(c.UserContext(), c.Params("tid"), req.Name, req.DataRegion)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Tenant updated", toTenantDTO(*t), nil)
}

// Delete godoc
// @Summary Soft-delete tenant & kill-switch sessions
// @Description Marks non-default tenant as purging and revokes all active tenant sessions (requires Step-Up MFA < 5m)
// @Tags Tenants
// @Produce json
// @Param tid path string true "Tenant ID"
// @Success 200 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants/{tid} [delete]
func (h *TenantHandler) Delete(c *fiber.Ctx) error {
	if err := h.uc.DeleteTenant(c.UserContext(), c.Params("tid")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Tenant deleted (status=purging); all sessions revoked", nil, nil)
}

func toTenantDTO(t domain.Tenant) dto.TenantResponse {
	var policy map[string]any
	_ = json.Unmarshal([]byte(t.SecurityPolicyJSON), &policy)
	return dto.TenantResponse{
		ID:                 t.ID,
		Slug:               t.Slug,
		Name:               t.Name,
		Status:             t.Status,
		DataRegion:         t.DataRegion,
		TenantAuthZVersion: t.TenantAuthZVersion,
		SecurityPolicy:     policy,
		CreatedAt:          t.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:          t.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

// UpdateSecurityPolicy godoc
// @Summary Update tenant security policy
// @Description Replace security policy JSON and increment tenant authz epoch
// @Tags Tenants
// @Accept json
// @Produce json
// @Param tid path string true "Tenant ID"
// @Param request body dto.UpdateSecurityPolicyRequest true "Security policy payload"
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Security BearerAuth
// @Router /tenants/{tid}/security-policy [put]
func (h *TenantHandler) UpdateSecurityPolicy(c *fiber.Ctx) error {
	var req dto.UpdateSecurityPolicyRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	ver, err := h.uc.UpdateSecurityPolicy(c.UserContext(), c.Params("tid"), req.SecurityPolicy)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Tenant security policy updated", map[string]any{
		"tenantId":           c.Params("tid"),
		"tenantAuthzVersion": ver,
	}, nil)
}

// UpsertOIDCProvider godoc
// @Summary Configure tenant OIDC identity provider
// @Description Create or update external OIDC provider configuration for a tenant
// @Tags Tenants
// @Accept json
// @Produce json
// @Param tid path string true "Tenant ID"
// @Param request body dto.UpsertIDPRequest true "OIDC IDP configuration"
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Security BearerAuth
// @Router /tenants/{tid}/idp-configs [put]
func (h *TenantHandler) UpsertOIDCProvider(c *fiber.Ctx) error {
	var req dto.UpsertIDPRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	cfg, err := h.uc.UpsertOIDCProvider(c.UserContext(), c.Params("tid"), req.ProviderAlias, req.IssuerURL, req.ClientID, req.ClientSecret, req.JWKSUri)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "OIDC provider configured", cfg, nil)
}
