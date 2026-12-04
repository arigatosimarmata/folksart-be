package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/domain"
)

type mockReportRepo struct {
	summary *domain.AccessSummary
	trends  []domain.RiskTrendItem
}

func (m *mockReportRepo) GetAccessSummary(ctx context.Context) (*domain.AccessSummary, error) {
	return m.summary, nil
}

func (m *mockReportRepo) GetRiskTrends(ctx context.Context) ([]domain.RiskTrendItem, error) {
	return m.trends, nil
}

func TestReportUsecaseSummaryAndTrends(t *testing.T) {
	repo := &mockReportRepo{
		summary: &domain.AccessSummary{
			TotalUsers:  10,
			ActiveUsers: 8,
			BannedUsers: 2,
		},
		trends: []domain.RiskTrendItem{
			{Date: "2026-08-17", AverageRisk: 25.5, CriticalLogs: 2},
		},
	}
	u := NewReportUsecase(repo)
	ctx := context.Background()

	summary, err := u.GetAccessSummary(ctx)
	if err != nil || summary == nil || summary.TotalUsers != 10 {
		t.Fatalf("expected total users 10, got %v (err: %v)", summary, err)
	}

	trends, err := u.GetRiskTrend(ctx)
	if err != nil || len(trends) != 1 {
		t.Fatalf("expected 1 trend item, got %d (err: %v)", len(trends), err)
	}
}
