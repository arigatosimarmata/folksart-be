package handlers

import (
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
	"github.com/gofiber/fiber/v2"
)

type ReportHandler struct {
	usecase domain.ReportUsecase
}

func NewReportHandler(u domain.ReportUsecase) *ReportHandler {
	return &ReportHandler{usecase: u}
}

// AccessSummary godoc
// @Summary Get tenant access governance summary report
// @Description Return aggregate user, role, KYC, and JIT access statistics for the actor's tenant
// @Tags Reports
// @Produce json
// @Success 200 {object} httputil.Response{data=domain.AccessSummary}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /reports/access-summary [get]
func (h *ReportHandler) AccessSummary(c *fiber.Ctx) error {
	resp, err := h.usecase.GetAccessSummary(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", resp, nil)
}

// RiskTrend godoc
// @Summary Get tenant risk score trend report
// @Description Return aggregate adaptive risk trend metrics for the actor's tenant
// @Tags Reports
// @Produce json
// @Success 200 {object} httputil.Response{data=[]domain.RiskTrendItem}
// @Failure 401 {object} httputil.Response
// @Failure 403 {object} httputil.Response
// @Security BearerAuth
// @Router /reports/risk-score-trend [get]
func (h *ReportHandler) RiskTrend(c *fiber.Ctx) error {
	resp, err := h.usecase.GetRiskTrend(c.UserContext())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", resp, nil)
}
