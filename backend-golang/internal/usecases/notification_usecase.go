package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type notificationUsecase struct {
	notifRepo domain.NotificationRepository
	authZRepo domain.AuthZRepository
	uow       domain.UnitOfWork
}

// NewNotificationUsecase creates a NotificationUsecase instance.
func NewNotificationUsecase(nr domain.NotificationRepository) domain.NotificationUsecase {
	return &notificationUsecase{notifRepo: nr}
}

// NewNotificationUsecaseWithDeps creates a hardened NotificationUsecase with authoritative checks.
func NewNotificationUsecaseWithDeps(nr domain.NotificationRepository, authZRepo domain.AuthZRepository, uow domain.UnitOfWork) domain.NotificationUsecase {
	return &notificationUsecase{
		notifRepo: nr,
		authZRepo: authZRepo,
		uow:       uow,
	}
}

func (u *notificationUsecase) ListRules(ctx context.Context) ([]domain.NotificationRule, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.notifRepo == nil {
		return []domain.NotificationRule{}, nil
	}
	return u.notifRepo.ListRules(ctx, actor.TenantID)
}

func (u *notificationUsecase) CreateRule(ctx context.Context, rule domain.NotificationRule) (*domain.NotificationRule, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}

	rule.EventName = strings.TrimSpace(rule.EventName)
	rule.Severity = normalizeNotifSeverity(rule.Severity)
	rule.Channel = normalizeNotifChannel(rule.Channel)
	rule.FallbackChannel = strings.ToUpper(strings.TrimSpace(rule.FallbackChannel))
	rule.RecipientTemplate = strings.TrimSpace(rule.RecipientTemplate)

	if rule.EventName == "" || rule.Severity == "" || rule.Channel == "" {
		return nil, fmt.Errorf("%w: valid eventName, severity, and channel required", errs.ErrBadRequest)
	}

	rule.ID = newUserUUIDv7()
	rule.TenantID = actor.TenantID
	rule.CreatedAt = time.Now().UTC()
	rule.UpdatedAt = rule.CreatedAt

	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if u.authZRepo != nil {
			_, actorPerms, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, "")
			if authErr != nil {
				return authErr
			}
			if !hasAnyPerm(actorPerms, "tenant:policy:manage") {
				return errs.ErrForbidden
			}
		}
		if u.notifRepo != nil {
			return u.notifRepo.StoreRule(txCtx, &rule)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &rule, nil
}

func (u *notificationUsecase) ListNotifications(ctx context.Context, _ string) ([]domain.Notification, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.notifRepo == nil {
		return []domain.Notification{}, nil
	}
	// Strictly self-only inbox lookup scoped to actor.TenantID and actor.UserID.
	return u.notifRepo.ListNotificationsByUserID(ctx, actor.TenantID, actor.UserID)
}

func (u *notificationUsecase) MarkAsRead(ctx context.Context, id string) error {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: notification id required", errs.ErrBadRequest)
	}
	if u.notifRepo == nil {
		return nil
	}
	return u.notifRepo.MarkAsRead(ctx, actor.TenantID, actor.UserID, id)
}

func normalizeNotifSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		return "Low"
	case "medium":
		return "Medium"
	case "high":
		return "High"
	case "critical":
		return "Critical"
	default:
		return ""
	}
}

func normalizeNotifChannel(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "EMAIL":
		return "EMAIL"
	case "SMS", "WEBHOOK", "IN_APP":
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return ""
	}
}
