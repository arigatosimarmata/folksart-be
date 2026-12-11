package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	mysqldriver "github.com/go-sql-driver/mysql"
)

const (
	notifRuleColumns = "id, tenant_id, event_type, severity, primary_channel, fallback_channel, recipient_template, is_active, created_at, updated_at"
	notifColumns     = "id, tenant_id, rule_id, user_id, title, message, channel, severity, status, read_at, created_at"
)

type mysqlNotificationRepository struct {
	db *sql.DB
}

// NewNotificationRepository initializes a MySQL-backed NotificationRepository.
func NewNotificationRepository(db *sql.DB) domain.NotificationRepository {
	return &mysqlNotificationRepository{db: db}
}

func (r *mysqlNotificationRepository) ListRules(ctx context.Context, tenantID string) ([]domain.NotificationRule, error) {
	query := fmt.Sprintf("SELECT %s FROM notification_rules WHERE tenant_id = ? ORDER BY event_type ASC", notifRuleColumns)
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to query notification rules: %w", err)
	}
	defer rows.Close()

	rules := make([]domain.NotificationRule, 0)
	for rows.Next() {
		var nr domain.NotificationRule
		var fallback, template sql.NullString
		err := rows.Scan(
			&nr.ID, &nr.TenantID, &nr.EventName, &nr.Severity, &nr.Channel,
			&fallback, &template, &nr.IsActive, &nr.CreatedAt, &nr.UpdatedAt,
		)
		if err == nil {
			nr.FallbackChannel = fallback.String
			nr.RecipientTemplate = template.String
			rules = append(rules, nr)
		}
	}
	return rules, nil
}

func (r *mysqlNotificationRepository) StoreRule(ctx context.Context, rule *domain.NotificationRule) error {
	log.Printf("[ALERT QUERY] INSERT into notification_rules for tenant: %s event: %s", rule.TenantID, rule.EventName)
	query := `
		INSERT INTO notification_rules (
			id, tenant_id, event_type, severity, primary_channel, fallback_channel, recipient_template, is_active, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	var fallback, template sql.NullString
	if rule.FallbackChannel != "" {
		fallback = sql.NullString{String: rule.FallbackChannel, Valid: true}
	}
	if rule.RecipientTemplate != "" {
		template = sql.NullString{String: rule.RecipientTemplate, Valid: true}
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query,
		rule.ID, rule.TenantID, rule.EventName, rule.Severity, rule.Channel,
		fallback, template, rule.IsActive, rule.CreatedAt.UTC(),
	)
	if err != nil {
		var me *mysqldriver.MySQLError
		if errors.As(err, &me) && me.Number == 1062 {
			return fmt.Errorf("%w: notification rule for event already exists in tenant", errs.ErrConflict)
		}
		return fmt.Errorf("failed to store notification rule: %w", err)
	}
	return nil
}

func (r *mysqlNotificationRepository) ListNotificationsByUserID(ctx context.Context, tenantID, userID string) ([]domain.Notification, error) {
	query := fmt.Sprintf("SELECT %s FROM notifications WHERE tenant_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 50", notifColumns)
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query notifications: %w", err)
	}
	defer rows.Close()

	notifs := make([]domain.Notification, 0)
	for rows.Next() {
		var n domain.Notification
		var ruleID sql.NullString
		var readAt sql.NullTime
		err := rows.Scan(
			&n.ID, &n.TenantID, &ruleID, &n.UserID, &n.Title, &n.Message,
			&n.Channel, &n.Severity, &n.Status, &readAt, &n.CreatedAt,
		)
		if err == nil {
			n.RuleID = ruleID.String
			if readAt.Valid {
				n.ReadAt = &readAt.Time
			}
			notifs = append(notifs, n)
		}
	}
	return notifs, nil
}

func (r *mysqlNotificationRepository) StoreNotification(ctx context.Context, notif *domain.Notification) error {
	log.Printf("[ALERT QUERY] INSERT into notifications for tenant: %s user: %s", notif.TenantID, notif.UserID)
	query := `
		INSERT INTO notifications (
			id, tenant_id, rule_id, user_id, title, message, channel, severity, status, read_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	var ruleID sql.NullString
	if notif.RuleID != "" {
		ruleID = sql.NullString{String: notif.RuleID, Valid: true}
	}
	sev := strings.TrimSpace(notif.Severity)
	if sev == "" {
		sev = "Medium"
	}
	status := strings.TrimSpace(notif.Status)
	if status == "" {
		status = "SENT"
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query,
		notif.ID, notif.TenantID, ruleID, notif.UserID, notif.Title, notif.Message,
		notif.Channel, sev, status, notif.ReadAt, notif.CreatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("failed to store notification: %w", err)
	}
	return nil
}

func (r *mysqlNotificationRepository) MarkAsRead(ctx context.Context, tenantID, userID, id string) error {
	log.Printf("[ALERT QUERY] UPDATE notifications mark read for tenant: %s user: %s id: %s", tenantID, userID, id)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE notifications
		SET read_at = COALESCE(read_at, UTC_TIMESTAMP(6)), status = 'READ'
		WHERE id = ? AND tenant_id = ? AND user_id = ?
	`, id, tenantID, userID)
	if err != nil {
		return fmt.Errorf("failed to mark notification as read: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to inspect affected notification rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: notification not found", errs.ErrNotFound)
	}
	return nil
}
