package handlers

import (
	"strconv"

	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
)

type AuditHandler struct {
	auditUsecase domain.AuditUsecase
}

func NewAuditHandler(au domain.AuditUsecase) *AuditHandler {
	return &AuditHandler{auditUsecase: au}
}

func (h *AuditHandler) ListAuditLogs(c *fiber.Ctx) error {
	severity := c.Query("severity")
	limitStr := c.Query("limit", "50")

	limit, _ := strconv.Atoi(limitStr)
	if limit <= 0 {
		limit = 50
	}

	logs, err := h.auditUsecase.GetAuditTrail(c.Context(), severity, limit)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	logDtos := make([]dto.AuditLogResponse, 0)
	for _, l := range logs {
		logDtos = append(logDtos, dto.AuditLogResponse{
			ID:           l.ID,
			Timestamp:    l.Timestamp.Format("2006-01-02 15:04:05"),
			ActorID:      l.ActorID,
			Actor:        l.ActorUsername,
			Action:       l.Action,
			Target:       l.TargetResource,
			Severity:     l.Severity,
			IPAddress:    l.IPAddress,
			PreviousHash: l.PreviousHash,
			CurrentHash:  l.CurrentHash,
		})
	}

	return httputil.WriteSuccessResponse(c, "Success", logDtos, map[string]interface{}{
		"limit": limit,
		"total": len(logDtos),
	})
}

func (h *AuditHandler) CreateLog(c *fiber.Ctx) error {
	var req dto.CreateAuditLogRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	actorID := req.ActorID
	if actorID == "" {
		actorID = req.Actor
	}

	newLog, err := h.auditUsecase.RecordAction(c.Context(), actorID, req.Actor, req.Action, req.Target, req.Severity, c.IP())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	res := dto.AuditLogResponse{
		ID:           newLog.ID,
		Timestamp:    newLog.Timestamp.Format("2006-01-02 15:04:05"),
		ActorID:      newLog.ActorID,
		Actor:        newLog.ActorUsername,
		Action:       newLog.Action,
		Target:       newLog.TargetResource,
		Severity:     newLog.Severity,
		IPAddress:    newLog.IPAddress,
		PreviousHash: newLog.PreviousHash,
		CurrentHash:  newLog.CurrentHash,
	}

	return httputil.WriteSuccessResponse(c, "Audit log created successfully", res, nil)
}

func (h *AuditHandler) SignLogs(c *fiber.Ctx) error {
	res, err := h.auditUsecase.SignAndVerifyLogs(c.Context())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Audit logs verified and signed successfully", res, nil)
}
