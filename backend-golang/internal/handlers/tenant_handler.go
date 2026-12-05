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

func (h *TenantHandler) Get(c *fiber.Ctx) error {
	t, err := h.uc.GetTenant(c.UserContext(), c.Params("tid"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", toTenantDTO(*t), nil)
}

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
