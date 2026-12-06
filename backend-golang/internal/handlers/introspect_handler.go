package handlers

import (
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type IntrospectHandler struct {
	uc *usecases.IntrospectUsecase
}

func NewIntrospectHandler(uc *usecases.IntrospectUsecase) *IntrospectHandler {
	return &IntrospectHandler{uc: uc}
}

// Introspect godoc
// @Summary Introspect opaque access token
// @Description RFC 7662 token introspection returning extended IAM claims and 60s EdDSA Phantom JWT
// @Tags Internal & Service Clients
// @Accept json
// @Produce json
// @Param X-Client-Id header string true "Service Client ID"
// @Param X-Client-Secret header string false "Service Client Secret"
// @Param X-Client-Cert-Thumbprint header string false "Client TLS certificate SHA-256 thumbprint"
// @Param request body dto.IntrospectRequest true "Token to introspect"
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} httputil.Response
// @Router /internal/introspect [post]
func (h *IntrospectHandler) Introspect(c *fiber.Ctx) error {
	clientID := c.Get("X-Client-Id")
	clientSecret := c.Get("X-Client-Secret")
	certThumb := c.Get("X-Client-Cert-Thumbprint")
	if _, err := h.uc.AuthenticateServiceClient(c.UserContext(), clientID, clientSecret, certThumb); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	var req dto.IntrospectRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := h.uc.Introspect(c.UserContext(), req.Token)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(resp)
}

// JWKS godoc
// @Summary Get internal Phantom JWT JWKS
// @Description Return active EdDSA public keys for verifying X-Internal-Identity-JWT
// @Tags Internal & Service Clients
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /internal/.well-known/jwks.json [get]
func (h *IntrospectHandler) JWKS(c *fiber.Ctx) error {
	return c.Status(fiber.StatusOK).JSON(h.uc.JWKS())
}

func actorTenant(c *fiber.Ctx) (string, error) {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok || actor.TenantID == "" {
		return "", errs.ErrUnauthorized
	}
	return actor.TenantID, nil
}

func toServiceClientDTO(sc domain.ServiceClient) dto.ServiceClientResponse {
	scopes := sc.AllowedScopes
	if scopes == nil {
		scopes = []string{}
	}
	return dto.ServiceClientResponse{
		ClientID:           sc.ClientID,
		TenantID:           sc.TenantID,
		Name:               sc.Name,
		AllowedScopes:      scopes,
		MTLSCertThumbprint: sc.MTLSCertThumbprint,
		Status:             sc.Status,
		HasSecondarySecret: sc.SecretHashSecondary != "",
		CreatedAt:          sc.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:          sc.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

// CreateServiceClient always binds the client to the caller's tenant (request body tenant is ignored).
// CreateServiceClient godoc
// @Summary Create machine service client
// @Description Create an internal service client within the caller tenant (secret returned once)
// @Tags Internal & Service Clients
// @Accept json
// @Produce json
// @Param request body dto.CreateServiceClientRequest true "Service client payload"
// @Success 201 {object} httputil.Response{data=map[string]string}
// @Security BearerAuth
// @Router /internal/service-clients [post]
func (h *IntrospectHandler) CreateServiceClient(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	var req dto.CreateServiceClientRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	cid, secret, err := h.uc.CreateServiceClient(c.UserContext(), tid, req.Name, req.MTLSCertThumbprint, req.AllowedScopes)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "Service client created. Store clientSecret now; it is shown only once.", map[string]string{
		"clientId":     cid,
		"clientSecret": secret,
	}, nil)
}

// ListServiceClients godoc
// @Summary List service clients
// @Description List all service clients registered under the caller tenant
// @Tags Internal & Service Clients
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.ServiceClientResponse}
// @Security BearerAuth
// @Router /internal/service-clients [get]
func (h *IntrospectHandler) ListServiceClients(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	list, err := h.uc.ListServiceClients(c.UserContext(), tid)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]dto.ServiceClientResponse, 0, len(list))
	for _, sc := range list {
		out = append(out, toServiceClientDTO(sc))
	}
	return httputil.WriteSuccessResponse(c, "Service clients", out, nil)
}

// GetServiceClient godoc
// @Summary Get service client detail
// @Description Fetch a service client within the caller tenant
// @Tags Internal & Service Clients
// @Produce json
// @Param client_id path string true "Service Client ID"
// @Success 200 {object} httputil.Response{data=dto.ServiceClientResponse}
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /internal/service-clients/{client_id} [get]
func (h *IntrospectHandler) GetServiceClient(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	sc, err := h.uc.GetServiceClient(c.UserContext(), tid, c.Params("client_id"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client", toServiceClientDTO(*sc), nil)
}

// UpdateServiceClient godoc
// @Summary Update service client
// @Description Update name, allowed scopes, or mTLS thumbprint for a service client
// @Tags Internal & Service Clients
// @Accept json
// @Produce json
// @Param client_id path string true "Service Client ID"
// @Param request body dto.UpdateServiceClientRequest true "Service client update payload"
// @Success 200 {object} httputil.Response{data=dto.ServiceClientResponse}
// @Security BearerAuth
// @Router /internal/service-clients/{client_id} [patch]
func (h *IntrospectHandler) UpdateServiceClient(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	var req dto.UpdateServiceClientRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	sc, err := h.uc.UpdateServiceClient(c.UserContext(), tid, c.Params("client_id"), req.Name, req.AllowedScopes, req.MTLSCertThumbprint)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client updated", toServiceClientDTO(*sc), nil)
}

// RotateSecret godoc
// @Summary Rotate service client secret
// @Description Promote primary secret to secondary grace slot and issue a new primary secret
// @Tags Internal & Service Clients
// @Produce json
// @Param client_id path string true "Service Client ID"
// @Success 200 {object} httputil.Response{data=map[string]string}
// @Security BearerAuth
// @Router /internal/service-clients/{client_id}/rotate-secret [post]
func (h *IntrospectHandler) RotateSecret(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	cid := c.Params("client_id")
	secret, err := h.uc.RotateServiceClientSecret(c.UserContext(), tid, cid)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client secret rotated", map[string]string{
		"clientId":     cid,
		"clientSecret": secret,
	}, nil)
}

// Revoke godoc
// @Summary Revoke service client
// @Description Immediately revoke a machine service client
// @Tags Internal & Service Clients
// @Produce json
// @Param client_id path string true "Service Client ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /internal/service-clients/{client_id}/revoke [post]
func (h *IntrospectHandler) Revoke(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	if err := h.uc.RevokeServiceClient(c.UserContext(), tid, c.Params("client_id")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client revoked", nil, nil)
}

// DeleteServiceClient godoc
// @Summary Delete service client
// @Description Permanently delete a machine service client within caller tenant
// @Tags Internal & Service Clients
// @Produce json
// @Param client_id path string true "Service Client ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /internal/service-clients/{client_id} [delete]
func (h *IntrospectHandler) DeleteServiceClient(c *fiber.Ctx) error {
	tid, err := actorTenant(c)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	if err := h.uc.DeleteServiceClient(c.UserContext(), tid, c.Params("client_id")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client deleted", nil, nil)
}
