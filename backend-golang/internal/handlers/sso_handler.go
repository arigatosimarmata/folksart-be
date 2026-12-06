package handlers

import (
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/dto"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type SSOHandler struct {
	uc *usecases.SSOUsecase
}

func NewSSOHandler(uc *usecases.SSOUsecase) *SSOHandler {
	return &SSOHandler{uc: uc}
}

// Authorize godoc
// @Summary Start Workforce OIDC SSO
// @Description Generate PKCE authorization URL for an external OIDC provider
// @Tags Workforce SSO
// @Produce json
// @Param provider path string true "IDP provider alias"
// @Param tenant query string false "Tenant slug"
// @Param redirect_uri query string false "Callback redirect URI"
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Router /auth/sso/{provider}/authorize [get]
func (h *SSOHandler) Authorize(c *fiber.Ctx) error {
	provider := c.Params("provider")
	tenantSlug := c.Query("tenant")
	redirectURI := c.Query("redirect_uri")
	res, err := h.uc.Authorize(c.UserContext(), tenantSlug, provider, redirectURI)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "OIDC authorization URL generated", res, nil)
}

// Callback godoc
// @Summary Complete Workforce OIDC SSO
// @Description Exchange authorization code and PKCE state for internal opaque session tokens
// @Tags Workforce SSO
// @Accept json
// @Produce json
// @Param provider path string true "IDP provider alias"
// @Param X-Device-Id header string false "Device identifier"
// @Param tenant query string false "Tenant slug"
// @Param request body dto.SSOCallbackRequest true "SSO callback payload"
// @Success 200 {object} httputil.Response{data=dto.TokenV1Response}
// @Failure 401 {object} httputil.Response
// @Router /auth/sso/{provider}/callback [post]
func (h *SSOHandler) Callback(c *fiber.Ctx) error {
	provider := c.Params("provider")
	tenantSlug := c.Query("tenant")
	var req dto.SSOCallbackRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := h.uc.Callback(c.UserContext(), tenantSlug, provider, req.State, req.Code, req.RedirectURI, c.Get("X-Device-Id"), c.IP())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Workforce SSO login successful", toTokenV1DTO(resp), nil)
}
