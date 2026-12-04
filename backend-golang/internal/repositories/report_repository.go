package repositories

import (
	"context"
	"database/sql"
	"fmt"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlReportRepository struct {
	db *sql.DB
}

// NewReportRepository initializes a MySQL-backed ReportRepository
func NewReportRepository(db *sql.DB) domain.ReportRepository {
	return &mysqlReportRepository{db: db}
}

func (r *mysqlReportRepository) GetAccessSummary(ctx context.Context) (*domain.AccessSummary, error) {
	summary := &domain.AccessSummary{
		RoleDistribution: make(map[string]int),
	}

	// 1. Count Users by Status
	statusQuery := `SELECT status, COUNT(*) FROM iam_users GROUP BY status`
	statusRows, err := r.db.QueryContext(ctx, statusQuery)
	if err != nil {
		return nil, fmt.Errorf("failed to query user status summary: %w", err)
	}
	defer statusRows.Close()

	for statusRows.Next() {
		var status string
		var count int
		if err := statusRows.Scan(&status, &count); err == nil {
			summary.TotalUsers += count
			switch status {
			case "Active":
				summary.ActiveUsers = count
			case "Banned":
				summary.BannedUsers = count
			}
		}
	}

	// 2. Count Suspicious KYC users
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iam_users WHERE kyc_status = 'Suspicious'`).Scan(&summary.SuspiciousUsers)

	// 3. MFA Enforced Rate
	var mfaCount int
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iam_users WHERE mfa_enabled = TRUE`).Scan(&mfaCount)
	if summary.TotalUsers > 0 {
		summary.MFAEnforcedRate = float64(mfaCount) / float64(summary.TotalUsers) * 100.0
	}

	// 4. Role Distribution
	roleRows, err := r.db.QueryContext(ctx, `SELECT role, COUNT(*) FROM iam_users GROUP BY role`)
	if err == nil {
		defer roleRows.Close()
		for roleRows.Next() {
			var role string
			var count int
			if err := roleRows.Scan(&role, &count); err == nil {
				summary.RoleDistribution[role] = count
			}
		}
	}

	// 5. Pending KYC count
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kyc_verifications WHERE status = 'Pending'`).Scan(&summary.PendingKYCCount)

	// 6. Pending Access Requests count
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE status = 'pending'`).Scan(&summary.PendingAccessReqs)

	return summary, nil
}

func (r *mysqlReportRepository) GetRiskTrends(ctx context.Context) ([]domain.RiskTrendItem, error) {
	query := `SELECT DATE(created_at) as log_date, COUNT(*) as critical_count 
		FROM audit_logs 
		WHERE severity = 'Critical' AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
		GROUP BY DATE(created_at) 
		ORDER BY log_date ASC`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query risk trends: %w", err)
	}
	defer rows.Close()

	var avgRisk float64
	_ = r.db.QueryRowContext(ctx, `SELECT IFNULL(AVG(risk_score), 0) FROM iam_users`).Scan(&avgRisk)

	var highRiskUsers int
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM iam_users WHERE risk_score > 70`).Scan(&highRiskUsers)

	trends := make([]domain.RiskTrendItem, 0)
	for rows.Next() {
		var logDate string
		var criticalCount int
		if err := rows.Scan(&logDate, &criticalCount); err == nil {
			trends = append(trends, domain.RiskTrendItem{
				Date:          logDate,
				AverageRisk:   avgRisk,
				CriticalLogs:  criticalCount,
				HighRiskUsers: highRiskUsers,
			})
		}
	}

	if len(trends) == 0 {
		trends = append(trends, domain.RiskTrendItem{
			Date:          "Today",
			AverageRisk:   avgRisk,
			CriticalLogs:  0,
			HighRiskUsers: highRiskUsers,
		})
	}

	return trends, nil
}
