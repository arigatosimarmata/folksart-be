package usecases

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const (
	walletLeaseDuration = 15 * time.Second
	walletMaxRetries    = 5
)

type WalletOutboxUsecase struct {
	outboxRepo domain.WalletOutboxRepository
	userRepo   domain.UserAccountLifecycleRepository
	arthaPay   domain.ArthaPayClient
}

func NewWalletOutboxUsecase(
	outboxRepo domain.WalletOutboxRepository,
	userRepo domain.UserAccountLifecycleRepository,
	arthaPay domain.ArthaPayClient,
) *WalletOutboxUsecase {
	return &WalletOutboxUsecase{
		outboxRepo: outboxRepo,
		userRepo:   userRepo,
		arthaPay:   arthaPay,
	}
}

// ProcessNext claims one HoL wallet.provision outbox event, reconciles GET /wallet/status on retry/ambiguous failure,
// saves wallet_ref on success, and retries with exponential backoff up to DLQ.
func (u *WalletOutboxUsecase) ProcessNext(ctx context.Context, workerID string) (bool, error) {
	if u.outboxRepo == nil || u.arthaPay == nil {
		return false, nil
	}
	ev, err := u.outboxRepo.ClaimNextWalletEvent(ctx, workerID, walletLeaseDuration)
	if err != nil || ev == nil {
		return false, err
	}

	var payload struct {
		UserID   string `json:"user_id"`
		TenantID string `json:"tenant_id"`
		Currency string `json:"currency"`
	}
	_ = json.Unmarshal([]byte(ev.PayloadJSON), &payload)
	userID := nonEmpty(payload.UserID, ev.AggregateID)
	tenantID := nonEmpty(payload.TenantID, ev.TenantID)
	currency := nonEmpty(payload.Currency, "IDR")

	var walletRef string
	// On retry after an ambiguous failure, reconcile wallet status first to prevent duplicate creation.
	if ev.RetryCount > 0 {
		exists, ref, statusErr := u.arthaPay.GetWalletStatus(ctx, userID)
		if statusErr == nil && exists && strings.TrimSpace(ref) != "" {
			walletRef = ref
		}
	}

	if walletRef == "" {
		ref, ambiguous, provErr := u.arthaPay.ProvisionWallet(ctx, tenantID, userID, ev.IdempotencyKey, currency)
		if provErr != nil {
			if ambiguous {
				if exists, recRef, statusErr := u.arthaPay.GetWalletStatus(ctx, userID); statusErr == nil && exists && strings.TrimSpace(recRef) != "" {
					walletRef = recRef
				}
			}
			if walletRef == "" {
				backoff := time.Duration(1<<min(ev.RetryCount, 5)) * time.Second
				_, retryErr := u.outboxRepo.RetryOrDLQOutboxEvent(ctx, ev.ID, workerID, walletMaxRetries, time.Now().UTC().Add(backoff))
				if retryErr != nil {
					return true, retryErr
				}
				return true, provErr
			}
		} else {
			walletRef = ref
		}
	}

	if u.userRepo != nil && walletRef != "" {
		if err := u.userRepo.UpdateWalletRef(ctx, userID, walletRef); err != nil {
			return true, err
		}
	}
	return true, u.outboxRepo.MarkOutboxSent(ctx, ev.ID, workerID)
}
