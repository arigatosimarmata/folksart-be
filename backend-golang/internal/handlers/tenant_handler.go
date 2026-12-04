package handlers

import (
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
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

func (h *TenantHandler) Create(c *fiber.Ctx) error {
	var req dto.CreateTenantRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	t, err := h.uc.CreateTenant(c.UserContext(), req.Slug, req.Name, req.DataRegion, req.SecurityPolicy)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Tenant onboarded", t, nil)
}

func (h *TenantHandler) Get(c *fiber.Ctx) error {
	t, err := h.uc.GetTenant(c.UserContext(), c.Params("tid"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", t, nil)
}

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
