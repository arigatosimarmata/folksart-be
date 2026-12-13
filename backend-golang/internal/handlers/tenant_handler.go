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
	cfg, err := h.uc.UpsertIDPConfig(
		c.UserContext(), c.Params("tid"), req.ProviderAlias, req.Protocol,
		req.IssuerURL, req.ClientID, req.ClientSecret, req.JWKSUri, req.SAMLMetadataXML, req.IPAllowlist,
	)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Identity provider configured", map[string]any{
		"id": cfg.ID, "providerAlias": cfg.ProviderAlias, "protocol": cfg.Protocol,
		"issuerUrl": cfg.IssuerURL, "clientId": cfg.ClientID, "jwksUri": cfg.JWKSUri, "isActive": cfg.IsActive,
	}, nil)
}

// UpsertSCIMConfig godoc
// @Summary Configure or rotate tenant SCIM 2.0 token
// @Description Generate a rotatable scoped SCIM bearer token and optional IP allowlist for a tenant
// @Tags Tenants
// @Accept json
// @Produce json
// @Param tid path string true "Tenant ID"
// @Param request body dto.UpsertSCIMConfigRequest false "SCIM configuration"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants/{tid}/scim-config [put]
func (h *TenantHandler) UpsertSCIMConfig(c *fiber.Ctx) error {
	var req dto.UpsertSCIMConfigRequest
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
		}
	}
	rawToken, cfg, err := h.uc.UpsertSCIMConfig(c.UserContext(), c.Params("tid"), req.ProviderAlias, req.IPAllowlist)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "SCIM token rotated", map[string]any{
		"providerAlias": cfg.ProviderAlias,
		"scimToken":     rawToken,
		"ipAllowlist":   req.IPAllowlist,
	}, nil)
}

// ListKillSwitch godoc
// @Summary List tenant kill-switch requests
// @Description List pending and executed 4-eyes kill-switch requests for a tenant
// @Tags Tenants
// @Produce json
// @Param tid path string true "Tenant ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants/{tid}/kill-switch [get]
func (h *TenantHandler) ListKillSwitch(c *fiber.Ctx) error {
	list, err := h.uc.ListKillSwitchRequests(c.UserContext(), c.Params("tid"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		item := map[string]any{
			"id":          r.ID,
			"tenantId":    r.TenantID,
			"scope":       r.Scope,
			"reason":      r.Reason,
			"emergency":   r.Emergency,
			"initiatorId": r.InitiatorID,
			"status":      r.Status,
			"createdAt":   r.CreatedAt.UTC().Format(time.RFC3339),
		}
		if r.ApproverID != nil {
			item["approverId"] = *r.ApproverID
		}
		if r.ExecutedAt != nil {
			item["executedAt"] = r.ExecutedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return httputil.WriteSuccessResponse(c, "Kill-switch requests", out, nil)
}

// KillSwitch godoc
// @Summary Initiate or execute tenant kill-switch (4-eyes)
// @Description Initiate a 4-eyes tenant kill-switch (or execute directly in emergency mode with Step-Up MFA < 5m)
// @Tags Tenants
// @Accept json
// @Produce json
// @Param tid path string true "Tenant ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /tenants/{tid}/kill-switch [post]
func (h *TenantHandler) KillSwitch(c *fiber.Ctx) error {
	var req struct {
		Scope            string `json:"scope"`
		Reason           string `json:"reason"`
		Emergency        bool   `json:"emergency"`
		ApproveRequestID string `json:"approveRequestId"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	res, err := h.uc.ExecuteOrInitiateKillSwitch(
		c.UserContext(), c.Params("tid"), req.Scope, req.Reason, req.Emergency, req.ApproveRequestID,
	)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	data := map[string]any{
		"id":                     res.ID,
		"tenantId":               res.TenantID,
		"scope":                  res.Scope,
		"reason":                 res.Reason,
		"emergency":              res.Emergency,
		"initiatorId":            res.InitiatorID,
		"status":                 res.Status,
		"requiresSecondApprover": res.Status == "pending",
		"createdAt":              res.CreatedAt.UTC().Format(time.RFC3339),
	}
	if res.ApproverID != nil {
		data["approverId"] = *res.ApproverID
	}
	if res.ExecutedAt != nil {
		data["executedAt"] = res.ExecutedAt.UTC().Format(time.RFC3339)
	}
	if res.Status == "pending" {
		return httputil.WriteAcceptedResponse(c, "Kill-switch initiated; awaiting 2nd platform admin approval", data, nil)
	}
	return httputil.WriteSuccessResponse(c, "Tenant kill-switch executed", data, nil)
}
