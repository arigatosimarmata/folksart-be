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

// ClosureEligibility godoc
// @Summary Check account self-closure eligibility
// @Description Verify cooling-off status and ArthaPay balance/transaction eligibility (allowed without ArthaPay when user has no wallet_ref)
// @Tags Account
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /account/closure-eligibility [get]
func (h *AccountHandler) ClosureEligibility(c *fiber.Ctx) error {
	res, err := h.uc.CheckEligibility(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Closure eligibility checked", res, nil)
}

// CloseAccount godoc
// @Summary Self-close account and erase personal DEK
// @Description Close authenticated customer account with Step-Up MFA < 5m and cryptographic DEK erasure
// @Tags Account
// @Produce json
// @Param Idempotency-Key header string false "Idempotency key"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /account/close [post]
func (h *AccountHandler) CloseAccount(c *fiber.Ctx) error {
	if err := h.uc.CloseAccount(c.UserContext()); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Account closed and personal encryption key erased", nil, nil)
}

// ArthaPayWebhook godoc
// @Summary Receive signed ArthaPay wallet webhook
// @Description Verify HMAC-SHA256 signature, ±5m timestamp window, and event idempotency from ArthaPay
// @Tags Account
// @Accept json
// @Produce json
// @Param X-ArthaPay-Signature header string true "HMAC-SHA256 signature"
// @Param X-Timestamp header string true "Unix timestamp seconds"
// @Param X-Event-Id header string true "Unique webhook event ID"
// @Success 200 {object} httputil.Response
// @Router /webhooks/arthapay [post]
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
