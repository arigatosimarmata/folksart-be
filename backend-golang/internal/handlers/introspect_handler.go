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
