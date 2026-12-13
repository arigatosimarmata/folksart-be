package handlers

import (
	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
)

type PolicyHandler struct {
	usecase domain.PolicyUsecase
}

func NewPolicyHandler(u domain.PolicyUsecase) *PolicyHandler {
	return &PolicyHandler{usecase: u}
}

// List godoc
// @Summary List authorization policies
// @Description List configured ABAC/CEL authorization policies
// @Tags Policies
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.PolicyResponse}
// @Security BearerAuth
// @Router /policies [get]
func (h *PolicyHandler) List(c *fiber.Ctx) error {
	resp, err := h.usecase.ListPolicies(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.PolicyResponse, 0)
	for _, p := range resp {
		dtos = append(dtos, mapPolicyToDTO(p))
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, nil)
}

// Create godoc
// @Summary Create authorization policy
// @Description Create a new authorization policy rule
// @Tags Policies
// @Accept json
// @Produce json
// @Param request body dto.CreatePolicyRequest true "Policy payload"
// @Success 200 {object} httputil.Response{data=dto.PolicyResponse}
// @Security BearerAuth
// @Router /policies [post]
func (h *PolicyHandler) Create(c *fiber.Ctx) error {
	var req dto.CreatePolicyRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	effect := "allow"
	if req.Effect != "" {
		effect = req.Effect
	}

	resp, err := h.usecase.CreatePolicy(c.UserContext(), domain.Policy{
		Name:            req.Name,
		Description:     req.Description,
		Effect:          effect,
		ResourcePattern: req.ResourcePattern,
		ActionPattern:   req.ActionPattern,
		CELExpression:   req.CELExpression,
		EnforcementMode: req.EnforcementMode,
		Priority:        req.Priority,
		IsActive:        req.IsActive,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Policy created successfully", mapPolicyToDTO(*resp), nil)
}

// Update godoc
// @Summary Update authorization policy
// @Description Update an existing authorization policy rule
// @Tags Policies
// @Accept json
// @Produce json
// @Param id path string true "Policy ID"
// @Param request body dto.CreatePolicyRequest true "Policy update payload"
// @Success 200 {object} httputil.Response{data=dto.PolicyResponse}
// @Security BearerAuth
// @Router /policies/{id} [patch]
func (h *PolicyHandler) Update(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, fiber.ErrBadRequest)
	}

	var req dto.CreatePolicyRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	resp, err := h.usecase.UpdatePolicy(c.UserContext(), id, domain.Policy{
		Name:            req.Name,
		Description:     req.Description,
		Effect:          req.Effect,
		ResourcePattern: req.ResourcePattern,
		ActionPattern:   req.ActionPattern,
		CELExpression:   req.CELExpression,
		EnforcementMode: req.EnforcementMode,
		Priority:        req.Priority,
		IsActive:        req.IsActive,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Policy updated successfully", mapPolicyToDTO(*resp), nil)
}

// Delete godoc
// @Summary Delete authorization policy
// @Description Delete an authorization policy by ID
// @Tags Policies
// @Produce json
// @Param id path string true "Policy ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /policies/{id} [delete]
func (h *PolicyHandler) Delete(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return httputil.WriteErrorResponse(c, fiber.ErrBadRequest)
	}

	err := h.usecase.DeletePolicy(c.UserContext(), id)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	return httputil.WriteSuccessResponse(c, "Policy deleted successfully", nil, nil)
}

// Evaluate godoc
// @Summary Evaluate policy decision
// @Description Simulate policy evaluation for a user, resource, and action
// @Tags Policies
// @Accept json
// @Produce json
// @Param request body dto.EvaluatePolicyRequest true "Evaluation input"
// @Success 200 {object} httputil.Response{data=dto.PolicyEvaluationResponse}
// @Security BearerAuth
// @Router /policies/evaluate [post]
func (h *PolicyHandler) Evaluate(c *fiber.Ctx) error {
	var req dto.EvaluatePolicyRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	resp, err := h.usecase.Evaluate(c.UserContext(), req.UserID, req.Resource, req.Action)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	res := dto.PolicyEvaluationResponse{
		UserID:   resp.UserID,
		Resource: resp.Resource,
		Action:   resp.Action,
		Decision: resp.Decision,
		Reason:   resp.Reason,
	}

	if resp.MatchedPolicy != nil {
		p := mapPolicyToDTO(*resp.MatchedPolicy)
		res.MatchedPolicy = &p
	}

	return httputil.WriteSuccessResponse(c, "Evaluation complete", res, nil)
}

// Validate godoc
// @Summary Validate compiled CEL policy (dry-run)
// @Description Validate CEL expression compilation and simulate enforcement decision
// @Tags Policies
// @Accept json
// @Produce json
// @Param id path string true "Policy ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /policies/{id}/validate [post]
func (h *PolicyHandler) Validate(c *fiber.Ctx) error {
	p3, ok := h.usecase.(domain.PolicyPhase3Usecase)
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	var req struct {
		UserID   string `json:"userId"`
		Resource string `json:"resource"`
		Action   string `json:"action"`
	}
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
		}
	}
	res, err := p3.ValidatePolicy(c.UserContext(), c.Params("id"), req.UserID, req.Resource, req.Action)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Policy validated", res, nil)
}

func mapPolicyToDTO(p domain.Policy) dto.PolicyResponse {
	mode := p.EnforcementMode
	if mode == "" {
		mode = "dry_run"
	}
	return dto.PolicyResponse{
		ID:              p.ID,
		Name:            p.Name,
		Description:     p.Description,
		Effect:          p.Effect,
		ResourcePattern: p.ResourcePattern,
		ActionPattern:   p.ActionPattern,
		CELExpression:   p.CELExpression,
		EnforcementMode: mode,
		Priority:        p.Priority,
		IsActive:        p.IsActive,
		CreatedAt:       p.CreatedAt.Format("2006-01-02 15:04:05"),
	}
}
