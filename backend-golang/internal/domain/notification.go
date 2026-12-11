package domain

import (
	"context"
	"time"
)

type NotificationRule struct {
	ID                string
	TenantID          string
	EventName         string
	Severity          string
	Channel           string // EMAIL, SMS, WEBHOOK, IN_APP
	FallbackChannel   string
	RecipientTemplate string
	IsActive          bool
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type Notification struct {
	ID        string
	TenantID  string
	RuleID    string
	UserID    string
	Title     string
	Message   string
	Channel   string
	Severity  string
	Status    string // QUEUED, SENT, FAILED, READ
	ReadAt    *time.Time
	CreatedAt time.Time
}

type NotificationRepository interface {
	ListRules(ctx context.Context, tenantID string) ([]NotificationRule, error)
	StoreRule(ctx context.Context, rule *NotificationRule) error
	ListNotificationsByUserID(ctx context.Context, tenantID, userID string) ([]Notification, error)
	StoreNotification(ctx context.Context, notif *Notification) error
	MarkAsRead(ctx context.Context, tenantID, userID, id string) error
}

type NotificationUsecase interface {
	ListRules(ctx context.Context) ([]NotificationRule, error)
	CreateRule(ctx context.Context, rule NotificationRule) (*NotificationRule, error)
	ListNotifications(ctx context.Context, userID string) ([]Notification, error)
	MarkAsRead(ctx context.Context, id string) error
}
