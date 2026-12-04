package handlers

import (
	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
)

type AccessRequestHandler struct {
	usecase domain.AccessRequestUsecase
}

func NewAccessRequestHandler(u domain.AccessRequestUsecase) *AccessRequestHandler {
	return &AccessRequestHandler{usecase: u}
}

func (h *AccessRequestHandler) Submit(c *fiber.Ctx) error {
	var req dto.CreateAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	resp, err := h.usecase.SubmitRequest(c.Context(), domain.AccessRequest{
		UserID:        req.UserID,
		RoleID:        req.RoleID,
		Reason:        req.Reason,
		DurationHours: req.DurationHours,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request submitted successfully", mapARToDTO(*resp), nil)
}

func (h *AccessRequestHandler) List(c *fiber.Ctx) error {
	status := c.Query("status")
	resp, err := h.usecase.ListRequests(c.Context(), status)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.AccessRequestResponse, 0)
	for _, req := range resp {
		dtos = append(dtos, mapARToDTO(req))
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, map[string]interface{}{"total": len(dtos)})
}

func (h *AccessRequestHandler) Approve(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, fiber.ErrBadRequest)
	}

	var req dto.ApproveAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	resp, err := h.usecase.ApproveRequest(c.Context(), id, req.Operator, req.Note)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request approved successfully", mapARToDTO(*resp), nil)
}

func (h *AccessRequestHandler) Reject(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, fiber.ErrBadRequest)
	}

	var req dto.RejectAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	resp, err := h.usecase.RejectRequest(c.Context(), id, req.Operator, req.Reason)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request rejected successfully", mapARToDTO(*resp), nil)
}

func mapARToDTO(r domain.AccessRequest) dto.AccessRequestResponse {
	res := dto.AccessRequestResponse{
		ID:            r.ID,
		UserID:        r.UserID,
		UserName:      r.UserName,
		RoleID:        r.RoleID,
		RoleName:      r.RoleName,
		Reason:        r.Reason,
		DurationHours: r.DurationHours,
		Status:        r.Status,
		CurrentStep:   r.CurrentStep,
		RequestedAt:   r.RequestedAt.Format("2006-01-02 15:04:05"),
	}
	if r.ExpiresAt != nil {
		t := r.ExpiresAt.Format("2006-01-02 15:04:05")
		res.ExpiresAt = &t
	}
	return res
}
