package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type mockReportRepo struct {
	summaries map[string]*domain.AccessSummary
	trends    map[string][]domain.RiskTrendItem
}

func (m *mockReportRepo) GetAccessSummary(_ context.Context, tenantID string) (*domain.AccessSummary, error) {
	if s, ok := m.summaries[tenantID]; ok {
		return s, nil
	}
	return &domain.AccessSummary{RoleDistribution: map[string]int{}}, nil
}

func (m *mockReportRepo) GetRiskTrends(_ context.Context, tenantID string) ([]domain.RiskTrendItem, error) {
	return m.trends[tenantID], nil
}

func TestReportUsecaseSummaryAndTrends(t *testing.T) {
	repo := &mockReportRepo{
		summaries: map[string]*domain.AccessSummary{
			"ten-1": {TotalUsers: 10, ActiveUsers: 8, BannedUsers: 2},
			"ten-2": {TotalUsers: 3, ActiveUsers: 3},
		},
		trends: map[string][]domain.RiskTrendItem{
			"ten-1": {{Date: "2026-12-09", AverageRisk: 25.5, CriticalLogs: 2}},
		},
	}
	u := NewReportUsecase(repo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "usr-auditor",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	summary, err := u.GetAccessSummary(ctx)
	if err != nil || summary == nil || summary.TotalUsers != 10 {
		t.Fatalf("expected total users 10 in ten-1, got %v (err: %v)", summary, err)
	}

	trends, err := u.GetRiskTrend(ctx)
	if err != nil || len(trends) != 1 {
		t.Fatalf("expected 1 trend item in ten-1, got %d (err: %v)", len(trends), err)
	}
}
