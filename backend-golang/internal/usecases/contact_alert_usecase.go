package usecases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type ContactAlertUsecase struct {
	outbox domain.ContactAlertOutbox
	users  domain.UserRepository
	kms    security.KMSProvider
	sender domain.ContactAlertSender
}

func NewContactAlertUsecase(outbox domain.ContactAlertOutbox, users domain.UserRepository, kms security.KMSProvider, sender domain.ContactAlertSender) *ContactAlertUsecase {
	return &ContactAlertUsecase{outbox: outbox, users: users, kms: kms, sender: sender}
}

// DeliverNext runs in the single API process. An unacknowledged alert remains
// pending, and provider retries reuse the outbox key after a restart.
func (u *ContactAlertUsecase) DeliverNext(ctx context.Context) (bool, error) {
	event, err := u.outbox.NextContactAlert(ctx)
	if err != nil || event == nil {
		return false, err
	}
	now := time.Now().UTC()
	var alert domain.ContactChangeAlert
	if err := json.Unmarshal([]byte(event.PayloadJSON), &alert); err != nil || alert.DestinationEnc == "" || (alert.Channel != "email" && alert.Channel != "phone") {
		return true, errors.Join(errors.New("contact alert has no valid encrypted destination"), u.outbox.FinishContactAlert(ctx, event.ID, "dlq", now))
	}
	if err := u.deliver(ctx, event, &alert); err != nil {
		if event.RetryCount >= 4 {
			return true, errors.Join(fmt.Errorf("contact alert exhausted delivery attempts: %w", err), u.outbox.FinishContactAlert(ctx, event.ID, "dlq", now))
		}
		delay := time.Minute * (1 << event.RetryCount)
		return true, errors.Join(err, u.outbox.FinishContactAlert(ctx, event.ID, "pending", now.Add(delay)))
	}
	return true, u.outbox.FinishContactAlert(ctx, event.ID, "sent", now)
}

func (u *ContactAlertUsecase) deliver(ctx context.Context, event *domain.OutboxEvent, alert *domain.ContactChangeAlert) error {
	user, err := u.users.GetByID(ctx, event.AggregateID)
	if err != nil {
		return errors.New("contact alert user lookup failed")
	}
	if user == nil || user.UserDEKErasedAt != nil {
		return nil
	}
	key, err := u.kms.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return errors.New("contact alert key unavailable")
	}
	destination, err := security.DecryptPII(key, alert.DestinationEnc)
	if err != nil {
		return errors.New("contact alert destination cannot be decrypted")
	}
	return u.sender.SendContactAlert(ctx, alert.Channel, destination, event.IdempotencyKey)
}
