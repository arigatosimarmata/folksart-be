package usecases

import (
	"context"
	"errors"
	"testing"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type mockNotifRepo struct {
	rules  []domain.NotificationRule
	notifs []domain.Notification
}

func (m *mockNotifRepo) ListRules(_ context.Context, tenantID string) ([]domain.NotificationRule, error) {
	out := make([]domain.NotificationRule, 0)
	for _, r := range m.rules {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *mockNotifRepo) StoreRule(_ context.Context, rule *domain.NotificationRule) error {
	m.rules = append(m.rules, *rule)
	return nil
}

func (m *mockNotifRepo) ListNotificationsByUserID(_ context.Context, tenantID, userID string) ([]domain.Notification, error) {
	out := make([]domain.Notification, 0)
	for _, n := range m.notifs {
		if n.TenantID == tenantID && n.UserID == userID {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *mockNotifRepo) StoreNotification(_ context.Context, notif *domain.Notification) error {
	m.notifs = append(m.notifs, *notif)
	return nil
}

func (m *mockNotifRepo) MarkAsRead(_ context.Context, tenantID, userID, id string) error {
	for i := range m.notifs {
		if m.notifs[i].ID == id && m.notifs[i].TenantID == tenantID && m.notifs[i].UserID == userID {
			m.notifs[i].Status = "READ"
			return nil
		}
	}
	return errs.ErrNotFound
}

func TestNotificationUsecaseRulesAndNotifs(t *testing.T) {
	repo := &mockNotifRepo{
		notifs: []domain.Notification{
			{ID: "n-1", TenantID: "ten-1", UserID: "usr-1", Title: "Security Alert"},
			{ID: "n-2", TenantID: "ten-1", UserID: "usr-other", Title: "Other User Alert"},
			{ID: "n-3", TenantID: "ten-2", UserID: "usr-1", Title: "Other Tenant Alert"},
		},
	}
	u := NewNotificationUsecase(repo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "usr-1",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	rule, err := u.CreateRule(ctx, domain.NotificationRule{
		EventName: "USER_RISK_ELEVATED",
		Severity:  "High",
		Channel:   "EMAIL",
		IsActive:  true,
	})
	if err != nil || rule == nil || rule.TenantID != "ten-1" {
		t.Fatalf("failed to create rule: %v", err)
	}

	rules, err := u.ListRules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("expected 1 rule in ten-1, got %d (err: %v)", len(rules), err)
	}

	// Self-only: usr-1 in ten-1 sees only n-1, ignoring caller-supplied userID
	notifs, err := u.ListNotifications(ctx, "usr-other")
	if err != nil || len(notifs) != 1 || notifs[0].ID != "n-1" {
		t.Fatalf("expected only self notification n-1, got %+v (err: %v)", notifs, err)
	}

	// Mark own notification read succeeds; marking another user's fails NotFound
	if err := u.MarkAsRead(ctx, "n-1"); err != nil {
		t.Fatalf("expected mark read n-1 to succeed: %v", err)
	}
	if err := u.MarkAsRead(ctx, "n-2"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for other user notification n-2, got %v", err)
	}
}
