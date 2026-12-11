package handlers

import (
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/usecases"
	"github.com/gofiber/fiber/v2"
)

type AccessReviewHandler struct {
	uc *usecases.AccessReviewUsecase
}

func NewAccessReviewHandler(uc *usecases.AccessReviewUsecase) *AccessReviewHandler {
	return &AccessReviewHandler{uc: uc}
}

func (h *AccessReviewHandler) List(c *fiber.Ctx) error {
	list, err := h.uc.List(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		out = append(out, mapAccessReview(r))
	}
	return httputil.WriteSuccessResponse(c, "Access reviews", out, nil)
}

func (h *AccessReviewHandler) Create(c *fiber.Ctx) error {
	var req struct {
		Name    string `json:"name"`
		DueDays int    `json:"dueDays"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	rev, err := h.uc.CreateCampaign(c.UserContext(), req.Name, req.DueDays)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteStatusSuccessResponse(c, fiber.StatusCreated, "Access review campaign created", mapAccessReview(*rev), nil)
}

func (h *AccessReviewHandler) Certify(c *fiber.Ctx) error {
	var req struct {
		ItemID   string `json:"itemId"`
		Decision string `json:"decision"`
	}
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	rev, err := h.uc.CertifyItem(c.UserContext(), c.Params("id"), req.ItemID, req.Decision, c.Get("Idempotency-Key"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Access review item certified", mapAccessReview(*rev), nil)
}

func mapAccessReview(r domain.AccessReview) map[string]any {
	items := make([]map[string]any, 0, len(r.Items))
	for _, it := range r.Items {
		m := map[string]any{
			"id":           it.ID,
			"reviewId":     it.ReviewID,
			"membershipId": it.MembershipID,
			"userId":       it.UserID,
			"userName":     it.UserName,
			"roleId":       it.RoleID,
			"roleName":     it.RoleName,
			"decision":     it.Decision,
		}
		if it.ReviewerID != nil {
			m["reviewerId"] = *it.ReviewerID
		}
		if it.DecidedAt != nil {
			m["decidedAt"] = it.DecidedAt.UTC().Format(time.RFC3339)
		}
		items = append(items, m)
	}
	return map[string]any{
		"id":        r.ID,
		"tenantId":  r.TenantID,
		"name":      r.Name,
		"status":    r.Status,
		"dueAt":     r.DueAt.UTC().Format(time.RFC3339),
		"createdAt": r.CreatedAt.UTC().Format(time.RFC3339),
		"items":     items,
	}
}
