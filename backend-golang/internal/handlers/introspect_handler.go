package handlers

import (
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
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

func (h *IntrospectHandler) CreateServiceClient(c *fiber.Ctx) error {
	var req dto.CreateServiceClientRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if req.TenantID == "" {
		if actor, ok := ctxutil.GetActor(c.UserContext()); ok {
			req.TenantID = actor.TenantID
		}
	}
	cid, secret, err := h.uc.CreateServiceClient(c.UserContext(), req.TenantID, req.Name, req.MTLSCertThumbprint, req.AllowedScopes)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client created", map[string]string{
		"clientId":     cid,
		"clientSecret": secret,
	}, nil)
}

func (h *IntrospectHandler) ListServiceClients(c *fiber.Ctx) error {
	tid := c.Query("tenantId")
	if tid == "" {
		if actor, ok := ctxutil.GetActor(c.UserContext()); ok {
			tid = actor.TenantID
		}
	}
	list, err := h.uc.ListServiceClients(c.UserContext(), tid)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service clients", list, nil)
}

func (h *IntrospectHandler) RotateSecret(c *fiber.Ctx) error {
	cid := c.Params("client_id")
	secret, err := h.uc.RotateServiceClientSecret(c.UserContext(), cid)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client secret rotated", map[string]string{
		"clientId":     cid,
		"clientSecret": secret,
	}, nil)
}

func (h *IntrospectHandler) Revoke(c *fiber.Ctx) error {
	cid := c.Params("client_id")
	if err := h.uc.RevokeServiceClient(c.UserContext(), cid); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Service client revoked", nil, nil)
}
