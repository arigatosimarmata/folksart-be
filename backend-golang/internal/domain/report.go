package domain

import (
	"context"
)

type AccessSummary struct {
	TotalUsers          int            `json:"totalUsers"`
	ActiveUsers         int            `json:"activeUsers"`
	BannedUsers         int            `json:"bannedUsers"`
	SuspiciousUsers     int            `json:"suspiciousUsers"`
	MFAEnforcedRate     float64        `json:"mfaEnforcedRate"`
	RoleDistribution    map[string]int `json:"roleDistribution"`
	PendingKYCCount     int            `json:"pendingKycCount"`
	PendingAccessReqs   int            `json:"pendingAccessReqs"`
}

type RiskTrendItem struct {
	Date          string  `json:"date"`
	AverageRisk   float64 `json:"averageRisk"`
	CriticalLogs  int     `json:"criticalLogs"`
	HighRiskUsers int     `json:"highRiskUsers"`
}

type ReportRepository interface {
	GetAccessSummary(ctx context.Context, tenantID string) (*AccessSummary, error)
	GetRiskTrends(ctx context.Context, tenantID string) ([]RiskTrendItem, error)
}

type ReportUsecase interface {
	GetAccessSummary(ctx context.Context) (*AccessSummary, error)
	GetRiskTrend(ctx context.Context) ([]RiskTrendItem, error)
}
