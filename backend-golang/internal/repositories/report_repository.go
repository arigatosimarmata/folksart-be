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

// NewReportRepository initializes a tenant-scoped MySQL-backed ReportRepository.
func NewReportRepository(db *sql.DB) domain.ReportRepository {
	return &mysqlReportRepository{db: db}
}

func (r *mysqlReportRepository) GetAccessSummary(ctx context.Context, tenantID string) (*domain.AccessSummary, error) {
	summary := &domain.AccessSummary{
		RoleDistribution: make(map[string]int),
	}
	exec := getTxOrDB(ctx, r.db)

	statusRows, err := exec.QueryContext(ctx, `
		SELECT u.status, tm.status, COUNT(*)
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ?
		GROUP BY u.status, tm.status
	`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query user status summary: %w", err)
	}
	defer statusRows.Close()

	for statusRows.Next() {
		var userStatus, memberStatus string
		var count int
		if err := statusRows.Scan(&userStatus, &memberStatus, &count); err == nil {
			summary.TotalUsers += count
			if userStatus == "Active" && memberStatus == "active" {
				summary.ActiveUsers += count
			} else if userStatus == "Banned" || userStatus == "Suspended" || userStatus == "Deactivated" || memberStatus != "active" {
				summary.BannedUsers += count
			}
		}
	}

	_ = exec.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.kyc_status IN ('Suspicious', 'Rejected_Infected')
	`, tenantID).Scan(&summary.SuspiciousUsers)

	var mfaCount int
	_ = exec.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.mfa_enabled = TRUE
	`, tenantID).Scan(&mfaCount)
	if summary.TotalUsers > 0 {
		summary.MFAEnforcedRate = float64(mfaCount) / float64(summary.TotalUsers) * 100.0
	}

	roleRows, err := exec.QueryContext(ctx, `
		SELECT r.name, COUNT(*)
		FROM user_roles ur
		INNER JOIN tenant_memberships tm ON tm.id = ur.membership_id
		INNER JOIN roles r ON r.id = ur.role_id
		WHERE tm.tenant_id = ? AND r.tenant_id = ?
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
		GROUP BY r.name
	`, tenantID, tenantID)
	if err == nil {
		defer roleRows.Close()
		for roleRows.Next() {
			var roleName string
			var count int
			if err := roleRows.Scan(&roleName, &count); err == nil {
				summary.RoleDistribution[roleName] = count
			}
		}
	}

	_ = exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM kyc_verifications WHERE tenant_id = ? AND status = 'Pending'`, tenantID).Scan(&summary.PendingKYCCount)
	_ = exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE tenant_id = ? AND status = 'pending'`, tenantID).Scan(&summary.PendingAccessReqs)

	return summary, nil
}

func (r *mysqlReportRepository) GetRiskTrends(ctx context.Context, tenantID string) ([]domain.RiskTrendItem, error) {
	exec := getTxOrDB(ctx, r.db)
	rows, err := exec.QueryContext(ctx, `
		SELECT DATE(created_at) AS log_date, COUNT(*) AS critical_count
		FROM audit_logs
		WHERE tenant_id = ? AND severity = 'CRITICAL' AND created_at >= DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 7 DAY)
		GROUP BY DATE(created_at)
		ORDER BY log_date ASC
	`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query risk trends: %w", err)
	}
	defer rows.Close()

	var avgRisk float64
	_ = exec.QueryRowContext(ctx, `
		SELECT IFNULL(AVG(u.risk_score), 0)
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ?
	`, tenantID).Scan(&avgRisk)

	var highRiskUsers int
	_ = exec.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id
		WHERE tm.tenant_id = ? AND u.risk_score > 70
	`, tenantID).Scan(&highRiskUsers)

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
