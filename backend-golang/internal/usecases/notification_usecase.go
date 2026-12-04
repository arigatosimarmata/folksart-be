package usecases

import (
	"context"
	"fmt"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type notificationUsecase struct {
	notifRepo domain.NotificationRepository
}

// NewNotificationUsecase creates a new NotificationUsecase instance
func NewNotificationUsecase(nr domain.NotificationRepository) domain.NotificationUsecase {
	return &notificationUsecase{notifRepo: nr}
}

func (u *notificationUsecase) ListRules(ctx context.Context) ([]domain.NotificationRule, error) {
	if u.notifRepo == nil {
		return []domain.NotificationRule{}, nil
	}
	return u.notifRepo.ListRules(ctx)
}

func (u *notificationUsecase) CreateRule(ctx context.Context, rule domain.NotificationRule) (*domain.NotificationRule, error) {
	if rule.EventName == "" || rule.Severity == "" {
		return nil, fmt.Errorf("%w: event name and severity required", errs.ErrBadRequest)
	}

	rule.ID = generateRandomID("rule")
	rule.CreatedAt = time.Now()
	rule.IsActive = true

	if u.notifRepo != nil {
		if err := u.notifRepo.StoreRule(ctx, &rule); err != nil {
			return nil, err
		}
	}

	return &rule, nil
}

func (u *notificationUsecase) ListNotifications(ctx context.Context, userID string) ([]domain.Notification, error) {
	if u.notifRepo == nil {
		return []domain.Notification{}, nil
	}
	return u.notifRepo.ListNotificationsByUserID(ctx, userID)
}
