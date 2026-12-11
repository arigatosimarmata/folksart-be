package handlers

import (
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type AccountHandler struct {
	uc *usecases.AccountClosureUsecase
}

func NewAccountHandler(uc *usecases.AccountClosureUsecase) *AccountHandler {
	return &AccountHandler{uc: uc}
}

func (h *AccountHandler) ClosureEligibility(c *fiber.Ctx) error {
	res, err := h.uc.CheckEligibility(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Closure eligibility checked", res, nil)
}

func (h *AccountHandler) CloseAccount(c *fiber.Ctx) error {
	if err := h.uc.CloseAccount(c.UserContext()); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Account closed and personal encryption key erased", nil, nil)
}

func (h *AccountHandler) ArthaPayWebhook(c *fiber.Ctx) error {
	res, err := h.uc.HandleArthaPayWebhook(
		c.UserContext(),
		c.Get("X-ArthaPay-Signature"),
		c.Get("X-Timestamp"),
		c.Get("X-Event-Id"),
		c.Body(),
	)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Webhook processed", res, nil)
}
