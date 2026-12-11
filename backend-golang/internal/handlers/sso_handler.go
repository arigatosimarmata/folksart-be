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

func (h *SSOHandler) SAMLMetadata(c *fiber.Ctx) error {
	xmlStr, err := h.uc.SAMLMetadata(c.UserContext(), c.Query("tenant"), c.Params("provider"), c.Query("acs_url"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	c.Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	return c.SendString(xmlStr)
}
