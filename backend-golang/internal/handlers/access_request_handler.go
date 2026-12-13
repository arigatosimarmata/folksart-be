package handlers

import (
	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/errs"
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

// Submit godoc
// @Summary Submit JIT access request
// @Description Request temporary JIT elevated role membership in the active tenant
// @Tags Access Requests
// @Accept json
// @Produce json
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body dto.CreateAccessRequest true "Access request payload"
// @Success 200 {object} httputil.Response{data=dto.AccessRequestResponse}
// @Security BearerAuth
// @Router /access-requests [post]
func (h *AccessRequestHandler) Submit(c *fiber.Ctx) error {
	var req dto.CreateAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var delegatePtr *string
	if req.DelegateApproverID != "" {
		d := req.DelegateApproverID
		delegatePtr = &d
	}
	resp, err := h.usecase.SubmitRequest(c.UserContext(), domain.AccessRequest{
		UserID:             req.UserID,
		RoleID:             req.RoleID,
		Reason:             req.Reason,
		DurationHours:      req.DurationHours,
		DelegateApproverID: delegatePtr,
		MultiStage:         req.MultiStage,
	}, c.Get("Idempotency-Key"))
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request submitted successfully", mapARToDTO(*resp), nil)
}

// List godoc
// @Summary List JIT access requests
// @Description List JIT access requests in caller tenant optionally filtered by status
// @Tags Access Requests
// @Produce json
// @Param status query string false "Filter status (pending, approved, rejected, expired, revoked)"
// @Success 200 {object} httputil.Response{data=[]dto.AccessRequestResponse}
// @Security BearerAuth
// @Router /access-requests [get]
func (h *AccessRequestHandler) List(c *fiber.Ctx) error {
	status := c.Query("status")
	resp, err := h.usecase.ListRequests(c.UserContext(), status)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.AccessRequestResponse, 0, len(resp))
	for _, req := range resp {
		dtos = append(dtos, mapARToDTO(req))
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, map[string]interface{}{"total": len(dtos)})
}

// Approve godoc
// @Summary Approve JIT access request
// @Description Approve a pending JIT access request (Step-Up MFA required for privileged L2 roles)
// @Tags Access Requests
// @Accept json
// @Produce json
// @Param id path string true "Access Request ID"
// @Param Idempotency-Key header string true "Idempotency key"
// @Param request body dto.ApproveAccessRequest true "Approval decision"
// @Success 200 {object} httputil.Response{data=dto.AccessRequestResponse}
// @Security BearerAuth
// @Router /access-requests/{id}/approve [post]
func (h *AccessRequestHandler) Approve(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var req dto.ApproveAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	resp, err := h.usecase.ApproveRequest(c.UserContext(), id, c.Get("Idempotency-Key"), req.Note)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request approved successfully", mapARToDTO(*resp), nil)
}

// Reject godoc
// @Summary Reject JIT access request
// @Description Reject a pending JIT access request
// @Tags Access Requests
// @Accept json
// @Produce json
// @Param id path string true "Access Request ID"
// @Param Idempotency-Key header string true "Idempotency key"
// @Param request body dto.RejectAccessRequest true "Rejection reason"
// @Success 200 {object} httputil.Response{data=dto.AccessRequestResponse}
// @Security BearerAuth
// @Router /access-requests/{id}/reject [post]
func (h *AccessRequestHandler) Reject(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	var req dto.RejectAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}

	resp, err := h.usecase.RejectRequest(c.UserContext(), id, c.Get("Idempotency-Key"), req.Reason)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Request rejected successfully", mapARToDTO(*resp), nil)
}

// Delegate godoc
// @Summary Delegate JIT access request approver
// @Description Assign a delegate approver for a pending JIT access request
// @Tags Access Requests
// @Accept json
// @Produce json
// @Param id path string true "Access Request ID"
// @Param request body dto.DelegateAccessRequest true "Delegate approver payload"
// @Success 200 {object} httputil.Response{data=dto.AccessRequestResponse}
// @Security BearerAuth
// @Router /access-requests/{id}/delegate [patch]
func (h *AccessRequestHandler) Delegate(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	p3, ok := h.usecase.(domain.AccessRequestPhase3Usecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	var req dto.DelegateAccessRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := p3.DelegateRequest(c.UserContext(), id, req.DelegateApproverID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Approver delegated", mapARToDTO(*resp), nil)
}

func mapARToDTO(r domain.AccessRequest) dto.AccessRequestResponse {
	res := dto.AccessRequestResponse{
		ID:                 r.ID,
		UserID:             r.UserID,
		UserName:           r.UserName,
		RoleID:             r.RoleID,
		RoleName:           r.RoleName,
		DelegateApproverID: r.DelegateApproverID,
		Reason:             r.Reason,
		DurationHours:      r.DurationHours,
		Status:             r.Status,
		CurrentStep:        r.CurrentStep,
		RequestedAt:        r.RequestedAt.Format("2006-01-02 15:04:05"),
	}
	if r.ExpiresAt != nil {
		t := r.ExpiresAt.Format("2006-01-02 15:04:05")
		res.ExpiresAt = &t
	}
	for _, a := range r.Approvals {
		res.Approvals = append(res.Approvals, dto.AccessRequestApprovalDTO{
			ID:           a.ID,
			ApproverID:   a.ApproverID,
			ApproverName: a.ApproverName,
			StepName:     a.StepName,
			Decision:     a.Decision,
			Note:         a.Note,
			ReviewedAt:   a.ReviewedAt.Format("2006-01-02 15:04:05"),
		})
	}
	return res
}
