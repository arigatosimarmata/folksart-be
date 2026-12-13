package handlers

import (
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type SupportRecoveryHandler struct {
	uc *usecases.SupportRecoveryUsecase
}

func NewSupportRecoveryHandler(uc *usecases.SupportRecoveryUsecase) *SupportRecoveryHandler {
	return &SupportRecoveryHandler{uc: uc}
}

// List godoc
// @Summary List support account recovery requests
// @Description List 4-eyes support account recovery requests in caller tenant (requires support:recovery:initiate or approve)
// @Tags Governance
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /support/recovery-requests [get]
func (h *SupportRecoveryHandler) List(c *fiber.Ctx) error {
	list, err := h.uc.List(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		out = append(out, mapRecovery(r))
	}
	return httputil.WriteSuccessResponse(c, "Support recovery requests", out, nil)
}

// Initiate godoc
// @Summary Initiate 4-eyes support account recovery
// @Description Create a maker-initiated support recovery request with KYC evidence reference
// @Tags Governance
// @Accept json
// @Produce json
// @Param Idempotency-Key header string false "Idempotency key"
// @Success 201 {object} httputil.Response
// @Security BearerAuth
// @Router /support/recovery-requests [post]
func (h *SupportRecoveryHandler) Initiate(c *fiber.Ctx) error {
	var req struct {
		TargetUserID string `json:"targetUserId"`
		EvidenceRef  string `json:"evidenceRef"`
		Reason       string `json:"reason"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	res, err := h.uc.Initiate(c.UserContext(), req.TargetUserID, req.EvidenceRef, req.Reason)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "Support recovery initiated", mapRecovery(*res), nil)
}

// Approve godoc
// @Summary Approve support account recovery (2nd Checker)
// @Description Checker approves recovery (SOD-01 + Step-Up MFA < 5m), resets auth factors, revokes sessions, and triggers 24h cooling-off
// @Tags Governance
// @Produce json
// @Param id path string true "Recovery Request ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /support/recovery-requests/{id}/approve [post]
func (h *SupportRecoveryHandler) Approve(c *fiber.Ctx) error {
	res, err := h.uc.Approve(c.UserContext(), c.Params("id"), c.Get("Idempotency-Key"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Support recovery approved", mapRecovery(*res), nil)
}

// Reject godoc
// @Summary Reject support account recovery
// @Description Reject a pending support account recovery request
// @Tags Governance
// @Accept json
// @Produce json
// @Param id path string true "Recovery Request ID"
// @Param Idempotency-Key header string false "Idempotency key"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /support/recovery-requests/{id}/reject [post]
func (h *SupportRecoveryHandler) Reject(c *fiber.Ctx) error {
	var req struct {
		Reason string `json:"reason"`
	}
	if len(c.Body()) > 0 {
		_ = c.BodyParser(&req)
	}
	res, err := h.uc.Reject(c.UserContext(), c.Params("id"), c.Get("Idempotency-Key"), req.Reason)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Support recovery rejected", mapRecovery(*res), nil)
}

func mapRecovery(r domain.SupportRecoveryRequest) map[string]any {
	out := map[string]any{
		"id":           r.ID,
		"tenantId":     r.TenantID,
		"targetUserId": r.TargetUserID,
		"makerAdminId": r.MakerAdminID,
		"evidenceRef":  r.EvidenceRef,
		"reason":       r.Reason,
		"status":       r.Status,
		"createdAt":    r.CreatedAt.UTC().Format(time.RFC3339),
	}
	if r.CheckerAdminID != nil {
		out["checkerAdminId"] = *r.CheckerAdminID
	}
	if r.DecidedAt != nil {
		out["decidedAt"] = r.DecidedAt.UTC().Format(time.RFC3339)
	}
	return out
}
