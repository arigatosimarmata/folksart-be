package handlers

import (
	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
)

type NotificationHandler struct {
	usecase domain.NotificationUsecase
}

func NewNotificationHandler(u domain.NotificationUsecase) *NotificationHandler {
	return &NotificationHandler{usecase: u}
}

func (h *NotificationHandler) ListRules(c *fiber.Ctx) error {
	resp, err := h.usecase.ListRules(c.Context())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.NotificationRuleResponse, 0)
	for _, rule := range resp {
		dtos = append(dtos, dto.NotificationRuleResponse{
			ID:        rule.ID,
			Name:      rule.EventName,
			Trigger:   rule.EventName,
			Severity:  rule.Severity,
			Channels:  []string{rule.Channel},
			Active:    rule.IsActive,
			CreatedAt: rule.CreatedAt.Format("2006-01-02 15:04:05"),
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, nil)
}

func (h *NotificationHandler) CreateRule(c *fiber.Ctx) error {
	var req dto.CreateNotificationRuleRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	channel := "EMAIL"
	if len(req.Channels) > 0 {
		channel = req.Channels[0]
	}

	eventName := req.Name
	if eventName == "" {
		eventName = req.Trigger
	}

	resp, err := h.usecase.CreateRule(c.Context(), domain.NotificationRule{
		EventName: eventName,
		Severity:  req.Severity,
		Channel:   channel,
		IsActive:  req.Active,
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	res := dto.NotificationRuleResponse{
		ID:        resp.ID,
		Name:      resp.EventName,
		Trigger:   resp.EventName,
		Severity:  resp.Severity,
		Channels:  []string{resp.Channel},
		Active:    resp.IsActive,
		CreatedAt: resp.CreatedAt.Format("2006-01-02 15:04:05"),
	}

	return httputil.WriteSuccessResponse(c, "Notification rule created successfully", res, nil)
}

func (h *NotificationHandler) ListNotifications(c *fiber.Ctx) error {
	userID, ok := c.Locals("userId").(string)
	if !ok || userID == "" {
		userID = "usr-8821"
	}
	resp, err := h.usecase.ListNotifications(c.Context(), userID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	dtos := make([]dto.NotificationResponse, 0)
	for _, n := range resp {
		dtos = append(dtos, dto.NotificationResponse{
			ID:        n.ID,
			Type:      n.Channel,
			Title:     n.Title,
			Body:      n.Message,
			Severity:  "Medium",
			Read:      n.ReadAt != nil,
			CreatedAt: n.CreatedAt.Format("2006-01-02 15:04:05"),
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", dtos, map[string]interface{}{"total": len(dtos)})
}
