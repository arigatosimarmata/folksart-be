package usecases

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type contactAlertOutboxFixture struct {
	event   domain.OutboxEvent
	status  string
	retryAt time.Time
}

func (f *contactAlertOutboxFixture) NextContactAlert(context.Context) (*domain.OutboxEvent, error) {
	return &f.event, nil
}

func (f *contactAlertOutboxFixture) FinishContactAlert(_ context.Context, _ string, status string, retryAt time.Time) error {
	f.status, f.retryAt = status, retryAt
	return nil
}

type contactAlertUserFixture struct {
	domain.UserRepository
	user *domain.IAMUser
}

func (f contactAlertUserFixture) GetByID(context.Context, string) (*domain.IAMUser, error) {
	return f.user, nil
}

type contactAlertSenderFixture struct {
	channel, destination, key string
	err                       error
}

func (f *contactAlertSenderFixture) SendContactAlert(_ context.Context, channel, destination, key string) error {
	f.channel, f.destination, f.key = channel, destination, key
	return f.err
}

func TestContactAlertDeliversEncryptedPriorAddressAndRetries(t *testing.T) {
	kms, err := security.NewLocalKMS("isolated-contact-alert-fixture-key")
	if err != nil {
		t.Fatal(err)
	}
	key, wrapped, err := kms.GenerateWrappedDEK(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	oldAddress := "previous@example.test"
	sealed, err := security.EncryptPII(key, oldAddress)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(domain.ContactChangeAlert{Channel: "email", DestinationEnc: sealed})
	if err != nil {
		t.Fatal(err)
	}
	outbox := &contactAlertOutboxFixture{event: domain.OutboxEvent{PayloadJSON: string(payload), IdempotencyKey: "fixture-event"}}
	user := contactAlertUserFixture{user: &domain.IAMUser{UserDEKKMSRef: wrapped, Email: "new@example.test"}}
	sender := &contactAlertSenderFixture{err: errors.New("provider unavailable")}
	uc := NewContactAlertUsecase(outbox, user, kms, sender)
	if found, err := uc.DeliverNext(t.Context()); !found || err == nil || outbox.status != "pending" || !outbox.retryAt.After(time.Now()) {
		t.Fatalf("expected failed delivery to schedule a retry, found=%v status=%q err=%v", found, outbox.status, err)
	}
	sender.err = nil
	if found, err := uc.DeliverNext(t.Context()); !found || err != nil || outbox.status != "sent" {
		t.Fatalf("expected successful retry to complete the event, found=%v status=%q err=%v", found, outbox.status, err)
	}
	if sender.channel != "email" || sender.destination != oldAddress || sender.key != "fixture-event" {
		t.Fatal("alert did not use the prior contact and stable idempotency key")
	}
}
