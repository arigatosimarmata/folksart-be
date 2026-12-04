package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/domain"
)

type mockNotifRepo struct {
	rules  []domain.NotificationRule
	notifs []domain.Notification
}

func (m *mockNotifRepo) ListRules(ctx context.Context) ([]domain.NotificationRule, error) {
	return m.rules, nil
}

func (m *mockNotifRepo) StoreRule(ctx context.Context, rule *domain.NotificationRule) error {
	m.rules = append(m.rules, *rule)
	return nil
}

func (m *mockNotifRepo) ListNotificationsByUserID(ctx context.Context, userID string) ([]domain.Notification, error) {
	return m.notifs, nil
}

func (m *mockNotifRepo) StoreNotification(ctx context.Context, notif *domain.Notification) error {
	m.notifs = append(m.notifs, *notif)
	return nil
}

func (m *mockNotifRepo) MarkAsRead(ctx context.Context, id string) error {
	return nil
}

func TestNotificationUsecaseRulesAndNotifs(t *testing.T) {
	repo := &mockNotifRepo{
		notifs: []domain.Notification{
			{ID: "n-1", UserID: "usr-1", Title: "Security Alert"},
		},
	}
	u := NewNotificationUsecase(repo)
	ctx := context.Background()

	rule, err := u.CreateRule(ctx, domain.NotificationRule{
		EventName: "USER_RISK_ELEVATED",
		Severity:  "High",
		Channel:   "EMAIL",
	})
	if err != nil || rule == nil {
		t.Fatalf("failed to create rule: %v", err)
	}

	rules, err := u.ListRules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}

	notifs, err := u.ListNotifications(ctx, "usr-1")
	if err != nil || len(notifs) != 1 {
		t.Fatalf("expected 1 notification, got %d", len(notifs))
	}
}
