package handlers

import (
	"net/http"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"folksart-be/backend-golang/internal/validation"
	"github.com/gofiber/fiber/v2"
)

type NotificationHandler struct {
	usecase domain.NotificationUsecase
}

func NewNotificationHandler(u domain.NotificationUsecase) *NotificationHandler {
	return &NotificationHandler{usecase: u}
}

// ListRules godoc
// @Summary List notification rules
// @Description Return configured security notification alert rules for the actor's tenant
// @Tags Audit & Notifications
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.NotificationRuleResponse}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /notification-rules [get]
func (h *NotificationHandler) ListRules(c *fiber.Ctx) error {
	resp, err := h.usecase.ListRules(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.NotificationRuleResponse, 0, len(resp))
	for _, rule := range resp {
		dtos = append(dtos, dto.NotificationRuleResponse{
			ID:              rule.ID,
			TenantID:        rule.TenantID,
			Name:            rule.EventName,
			Trigger:         rule.EventName,
			Severity:        rule.Severity,
			Channels:        []string{rule.Channel},
			FallbackChannel: rule.FallbackChannel,
			Active:          rule.IsActive,
			CreatedAt:       rule.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, nil)
}

// CreateRule godoc
// @Summary Create notification rule
// @Description Create an alerting rule for security/governance events within the actor's tenant
// @Tags Audit & Notifications
// @Accept json
// @Produce json
// @Param request body dto.CreateNotificationRuleRequest true "Notification rule payload"
// @Success 201 {object} httputil.Response{data=dto.NotificationRuleResponse}
// @Failure 400 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Failure 409 {object} httputil.Response
// @Security BearerAuth
// @Router /notification-rules [post]
func (h *NotificationHandler) CreateRule(c *fiber.Ctx) error {
	var req dto.CreateNotificationRuleRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if validationErrors := validation.ValidateStruct(req); len(validationErrors) > 0 {
		return httputil.WriteValidationErrorResponse(c, validationErrors)
	}

	channel := "EMAIL"
	if len(req.Channels) > 0 {
		channel = req.Channels[0]
	}
	eventName := strings.TrimSpace(req.Trigger)
	if eventName == "" {
		eventName = strings.TrimSpace(req.Name)
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}

	resp, err := h.usecase.CreateRule(c.UserContext(), domain.NotificationRule{
		EventName:       eventName,
		Severity:        req.Severity,
		Channel:         channel,
		FallbackChannel: req.FallbackChannel,
		IsActive:        active,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	res := dto.NotificationRuleResponse{
		ID:              resp.ID,
		TenantID:        resp.TenantID,
		Name:            resp.EventName,
		Trigger:         resp.EventName,
		Severity:        resp.Severity,
		Channels:        []string{resp.Channel},
		FallbackChannel: resp.FallbackChannel,
		Active:          resp.IsActive,
		CreatedAt:       resp.CreatedAt.UTC().Format(time.RFC3339),
	}

	return httputil.WriteStatusSuccessResponse(c, http.StatusCreated, "Notification rule created successfully", res, nil)
}

// ListNotifications godoc
// @Summary List authenticated user's notifications
// @Description Return security notifications belonging strictly to the authenticated user in their active tenant
// @Tags Audit & Notifications
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.NotificationResponse}
// @Failure 401 {object} httputil.Response
// @Security BearerAuth
// @Router /notifications [get]
func (h *NotificationHandler) ListNotifications(c *fiber.Ctx) error {
	resp, err := h.usecase.ListNotifications(c.UserContext(), "")
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.NotificationResponse, 0, len(resp))
	for _, n := range resp {
		sev := n.Severity
		if sev == "" {
			sev = "Medium"
		}
		dtos = append(dtos, dto.NotificationResponse{
			ID:        n.ID,
			TenantID:  n.TenantID,
			Type:      n.Channel,
			Title:     n.Title,
			Body:      n.Message,
			Severity:  sev,
			Status:    n.Status,
			Read:      n.ReadAt != nil || n.Status == "READ",
			CreatedAt: n.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, map[string]interface{}{"total": len(dtos)})
}

// MarkRead godoc
// @Summary Mark notification as read
// @Description Mark a notification belonging to the authenticated user as READ
// @Tags Audit & Notifications
// @Produce json
// @Param id path string true "Notification ID"
// @Success 200 {object} httputil.Response
// @Failure 401 {object} httputil.Response
// @Failure 404 {object} httputil.Response
// @Security BearerAuth
// @Router /notifications/{id}/read [patch]
func (h *NotificationHandler) MarkRead(c *fiber.Ctx) error {
	id := strings.TrimSpace(c.Params("id"))
	if id == "" {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.usecase.MarkAsRead(c.UserContext(), id); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Notification marked as read", map[string]any{"id": id, "read": true}, nil)
}
