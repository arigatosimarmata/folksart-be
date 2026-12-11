package usecases

import (
	"context"

	"folksart-be/backend-golang/internal/domain"
)

type reportUsecase struct {
	reportRepo domain.ReportRepository
}

// NewReportUsecase creates a tenant-isolated ReportUsecase instance.
func NewReportUsecase(rr domain.ReportRepository) domain.ReportUsecase {
	return &reportUsecase{reportRepo: rr}
}

func (u *reportUsecase) GetAccessSummary(ctx context.Context) (*domain.AccessSummary, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.reportRepo == nil {
		return &domain.AccessSummary{
			RoleDistribution: make(map[string]int),
		}, nil
	}
	return u.reportRepo.GetAccessSummary(ctx, actor.TenantID)
}

func (u *reportUsecase) GetRiskTrend(ctx context.Context) ([]domain.RiskTrendItem, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.reportRepo == nil {
		return []domain.RiskTrendItem{}, nil
	}
	return u.reportRepo.GetRiskTrends(ctx, actor.TenantID)
}
