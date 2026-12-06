package handlers

import (
	"github.com/gofiber/fiber/v2"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/domain"
)

type ReportHandler struct {
	usecase domain.ReportUsecase
}

func NewReportHandler(u domain.ReportUsecase) *ReportHandler {
	return &ReportHandler{usecase: u}
}

// AccessSummary godoc
// @Summary Get access governance summary report
// @Description Return aggregate user/role/access statistics
// @Tags Reports
// @Produce json
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Security BearerAuth
// @Router /reports/access-summary [get]
func (h *ReportHandler) AccessSummary(c *fiber.Ctx) error {
	resp, err := h.usecase.GetAccessSummary(c.Context())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", resp, nil)
}

// RiskTrend godoc
// @Summary Get risk score trend report
// @Description Return aggregate adaptive risk trend metrics
// @Tags Reports
// @Produce json
// @Success 200 {object} httputil.Response{data=map[string]interface{}}
// @Security BearerAuth
// @Router /reports/risk-score-trend [get]
func (h *ReportHandler) RiskTrend(c *fiber.Ctx) error {
	resp, err := h.usecase.GetRiskTrend(c.Context())
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", resp, nil)
}
