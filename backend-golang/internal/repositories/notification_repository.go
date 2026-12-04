package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const (
	notifRuleColumns = "id, event_name, severity, channel, recipient_template, is_active, created_at"
	notifColumns     = "id, user_id, title, message, channel, status, read_at, created_at"
)

type mysqlNotificationRepository struct {
	db *sql.DB
}

// NewNotificationRepository initializes a MySQL-backed NotificationRepository
func NewNotificationRepository(db *sql.DB) domain.NotificationRepository {
	return &mysqlNotificationRepository{db: db}
}

func (r *mysqlNotificationRepository) ListRules(ctx context.Context) ([]domain.NotificationRule, error) {
	query := fmt.Sprintf("SELECT %s FROM notification_rules ORDER BY event_name ASC", notifRuleColumns)
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query notification rules: %w", err)
	}
	defer rows.Close()

	rules := make([]domain.NotificationRule, 0)
	for rows.Next() {
		var nr domain.NotificationRule
		var channel, template sql.NullString

		err := rows.Scan(
			&nr.ID, &nr.EventName, &nr.Severity, &channel,
			&template, &nr.IsActive, &nr.CreatedAt,
		)
		if err == nil {
			nr.Channel = channel.String
			nr.RecipientTemplate = template.String
			rules = append(rules, nr)
		}
	}
	return rules, nil
}

func (r *mysqlNotificationRepository) StoreRule(ctx context.Context, rule *domain.NotificationRule) error {
	log.Printf("[ALERT QUERY] INSERT into notification_rules for event: %s", rule.EventName)
	query := `INSERT INTO notification_rules (id, event_name, severity, channel, recipient_template, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		rule.ID, rule.EventName, rule.Severity, rule.Channel,
		rule.RecipientTemplate, rule.IsActive, rule.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store notification rule: %w", err)
	}
	return nil
}

func (r *mysqlNotificationRepository) ListNotificationsByUserID(ctx context.Context, userID string) ([]domain.Notification, error) {
	query := fmt.Sprintf("SELECT %s FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50", notifColumns)
	rows, err := r.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query notifications: %w", err)
	}
	defer rows.Close()

	notifs := make([]domain.Notification, 0)
	for rows.Next() {
		var n domain.Notification
		var readAt sql.NullTime

		err := rows.Scan(
			&n.ID, &n.UserID, &n.Title, &n.Message,
			&n.Channel, &n.Status, &readAt, &n.CreatedAt,
		)
		if err == nil {
			if readAt.Valid {
				n.ReadAt = &readAt.Time
			}
			notifs = append(notifs, n)
		}
	}
	return notifs, nil
}

func (r *mysqlNotificationRepository) StoreNotification(ctx context.Context, notif *domain.Notification) error {
	log.Printf("[ALERT QUERY] INSERT into notifications for user: %s (title: %s)", notif.UserID, notif.Title)
	query := `INSERT INTO notifications (id, user_id, title, message, channel, status, read_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		notif.ID, notif.UserID, notif.Title, notif.Message,
		notif.Channel, notif.Status, notif.ReadAt, notif.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store notification: %w", err)
	}
	return nil
}

func (r *mysqlNotificationRepository) MarkAsRead(ctx context.Context, id string) error {
	log.Printf("[ALERT QUERY] UPDATE notifications mark read for ID: %s", id)
	query := `UPDATE notifications SET read_at = NOW(), status = 'READ' WHERE id = ?`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to mark notification as read: %w", err)
	}
	return nil
}
