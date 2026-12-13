package handlers

import (
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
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
// @Summary Start Workforce SSO (OIDC / SAML)
// @Description Generate authorization URL for configured tenant OIDC/SAML IdP provider
// @Tags Auth & Sessions
// @Produce json
// @Param provider path string true "IdP Provider Alias"
// @Param tenant query string true "Tenant slug"
// @Param redirect_uri query string false "OIDC callback URL"
// @Param saml_acs_url query string false "SAML ACS URL"
// @Success 200 {object} httputil.Response
// @Router /auth/sso/{provider}/authorize [get]
func (h *SSOHandler) Authorize(c *fiber.Ctx) error {
	provider := c.Params("provider")
	tenantSlug := c.Query("tenant")
	redirectURI := c.Query("redirect_uri")
	res, err := h.uc.Authorize(c.UserContext(), tenantSlug, provider, redirectURI, c.Query("saml_acs_url"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "SSO authorization URL generated", res, nil)
}

// Callback godoc
// @Summary Complete Workforce SSO callback
// @Description Exchange OIDC code or SAML assertion into opaque session tokens
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param provider path string true "IdP Provider Alias"
// @Param tenant query string true "Tenant slug"
// @Param X-Device-Id header string true "Device ID"
// @Param request body dto.SSOCallbackRequest true "OIDC or SAML callback payload"
// @Success 200 {object} httputil.Response{data=dto.TokenV1Response}
// @Router /auth/sso/{provider}/callback [post]
func (h *SSOHandler) Callback(c *fiber.Ctx) error {
	provider := c.Params("provider")
	tenantSlug := c.Query("tenant")
	var req dto.SSOCallbackRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	var (
		resp *domain.TokenResponse
		err  error
	)
	if req.SAMLResponse != "" {
		resp, err = h.uc.CallbackSAML(c.UserContext(), tenantSlug, provider, req.SAMLResponse, req.RelayState, c.Get("X-Device-Id"), c.IP())
	} else {
		resp, err = h.uc.Callback(c.UserContext(), tenantSlug, provider, req.State, req.Code, req.RedirectURI, c.Get("X-Device-Id"), c.IP())
	}
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Workforce SSO login successful", toTokenV1DTO(resp), nil)
}

// SAMLMetadata godoc
// @Summary Get SAML 2.0 Service Provider metadata XML
// @Description Return SAML 2.0 SP metadata XML for tenant IdP configuration
// @Tags Auth & Sessions
// @Produce application/xml
// @Param provider path string true "IdP Provider Alias"
// @Param tenant query string true "Tenant slug"
// @Param acs_url query string false "Assertion Consumer Service URL"
// @Success 200 {string} string "XML Metadata"
// @Router /auth/sso/{provider}/saml/metadata [get]
func (h *SSOHandler) SAMLMetadata(c *fiber.Ctx) error {
	xmlStr, err := h.uc.SAMLMetadata(c.UserContext(), c.Query("tenant"), c.Params("provider"), c.Query("acs_url"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	c.Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	return c.SendString(xmlStr)
}
