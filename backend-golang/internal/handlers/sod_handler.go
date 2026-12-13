package handlers

import (
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type SoDHandler struct {
	uc *usecases.SoDUsecase
}

func NewSoDHandler(uc *usecases.SoDUsecase) *SoDHandler {
	return &SoDHandler{uc: uc}
}

// List godoc
// @Summary List Separation of Duties (SoD) rules
// @Description List active and inactive SoD rules in caller tenant
// @Tags Governance
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /sod-rules [get]
func (h *SoDHandler) List(c *fiber.Ctx) error {
	rules, err := h.uc.List(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		out = append(out, mapSoDRule(r))
	}
	return httputil.WriteSuccessResponse(c, "SoD rules", out, nil)
}

// Create godoc
// @Summary Create SoD rule
// @Description Create a Separation of Duties conflicting role-pair rule
// @Tags Governance
// @Accept json
// @Produce json
// @Param Idempotency-Key header string false "Idempotency key"
// @Success 201 {object} httputil.Response
// @Security BearerAuth
// @Router /sod-rules [post]
func (h *SoDHandler) Create(c *fiber.Ctx) error {
	var req struct {
		RuleCode        string `json:"ruleCode"`
		RoleAID         string `json:"roleAId"`
		RoleBID         string `json:"roleBId"`
		EnforcementMode string `json:"enforcementMode"`
		Reason          string `json:"reason"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	res, err := h.uc.Create(c.UserContext(), domain.SoDRule{
		RuleCode:        req.RuleCode,
		RoleAID:         req.RoleAID,
		RoleBID:         req.RoleBID,
		EnforcementMode: req.EnforcementMode,
		Reason:          req.Reason,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "SoD rule created", mapSoDRule(*res), nil)
}

// Update godoc
// @Summary Update SoD rule
// @Description Update enforcement mode, reason, or active flag of an SoD rule
// @Tags Governance
// @Accept json
// @Produce json
// @Param id path string true "SoD Rule ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /sod-rules/{id} [patch]
func (h *SoDHandler) Update(c *fiber.Ctx) error {
	var req struct {
		EnforcementMode string `json:"enforcementMode"`
		Reason          string `json:"reason"`
		IsActive        *bool  `json:"isActive"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	res, err := h.uc.Update(c.UserContext(), c.Params("id"), req.EnforcementMode, req.Reason, req.IsActive)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "SoD rule updated", mapSoDRule(*res), nil)
}

// Delete godoc
// @Summary Delete SoD rule
// @Description Delete an SoD rule from caller tenant
// @Tags Governance
// @Produce json
// @Param id path string true "SoD Rule ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /sod-rules/{id} [delete]
func (h *SoDHandler) Delete(c *fiber.Ctx) error {
	if err := h.uc.Delete(c.UserContext(), c.Params("id")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "SoD rule deleted", nil, nil)
}

func mapSoDRule(r domain.SoDRule) map[string]any {
	return map[string]any{
		"id":              r.ID,
		"tenantId":        r.TenantID,
		"ruleCode":        r.RuleCode,
		"roleAId":         r.RoleAID,
		"roleBId":         r.RoleBID,
		"enforcementMode": r.EnforcementMode,
		"reason":          r.Reason,
		"isActive":        r.IsActive,
		"createdAt":       r.CreatedAt.UTC().Format(time.RFC3339),
	}
}
