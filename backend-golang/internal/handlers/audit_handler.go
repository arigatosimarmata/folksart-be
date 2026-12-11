package handlers

import (
	"strconv"
	"time"

	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"github.com/gofiber/fiber/v2"
)

type AuditHandler struct {
	auditUsecase domain.AuditUsecase
}

func NewAuditHandler(au domain.AuditUsecase) *AuditHandler {
	return &AuditHandler{auditUsecase: au}
}

// ListAuditLogs godoc
// @Summary List tamper-evident audit logs
// @Description Query immutable tenant-scoped audit log records filtered by severity and limit
// @Tags Audit & Notifications
// @Produce json
// @Param severity query string false "Filter by severity (INFO, WARN, CRITICAL)"
// @Param limit query int false "Max rows (1..200)" default(50)
// @Success 200 {object} httputil.Response{data=[]dto.AuditLogResponse}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /audit-logs [get]
func (h *AuditHandler) ListAuditLogs(c *fiber.Ctx) error {
	severity := c.Query("severity")
	limitStr := c.Query("limit", "50")

	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}

	logs, err := h.auditUsecase.GetAuditTrail(c.UserContext(), severity, limit)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}

	logDtos := make([]dto.AuditLogResponse, 0, len(logs))
	for _, l := range logs {
		logDtos = append(logDtos, dto.AuditLogResponse{
			ID:           l.ID,
			TenantID:     l.TenantID,
			PartitionSeq: l.PartitionSeq,
			Timestamp:    l.Timestamp.UTC().Format(time.RFC3339),
			ActorID:      l.ActorID,
			Actor:        l.ActorUsername,
			Action:       l.Action,
			Target:       l.TargetResource,
			Severity:     l.Severity,
			Outcome:      l.Outcome,
			TraceID:      l.TraceID,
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

// SignLogs godoc
// @Summary Verify audit hash chain integrity
// @Description Verify tenant-scoped audit log hash chain integrity and produce signature summary
// @Tags Audit & Notifications
// @Produce json
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /audit-logs/sign [post]
func (h *AuditHandler) SignLogs(c *fiber.Ctx) error {
	res, err := h.auditUsecase.SignAndVerifyLogs(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Audit logs verified and signed successfully", res, nil)
}
