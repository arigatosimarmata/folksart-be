package usecases

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type ClosureEligibilityResult struct {
	Eligible         bool   `json:"eligible"`
	Reason           string `json:"reason,omitempty"`
	WalletRef        string `json:"walletRef,omitempty"`
	CoolingOffActive bool   `json:"coolingOffActive"`
}

type AccountClosureUsecase struct {
	userRepo      domain.UserRepository
	lifecycleRepo domain.UserAccountLifecycleRepository
	sessionRepo   domain.SessionRepository
	sessionStore  domain.SessionStore
	authZRepo     domain.AuthZRepository
	auditRepo     domain.AuditRepository
	idemRepo      domain.IdempotencyRepository
	arthaPay      domain.ArthaPayClient
	uow           domain.UnitOfWork
	webhookSecret string
}

func NewAccountClosureUsecase(
	userRepo domain.UserRepository,
	sessionRepo domain.SessionRepository,
	sessionStore domain.SessionStore,
	authZRepo domain.AuthZRepository,
	auditRepo domain.AuditRepository,
	idemRepo domain.IdempotencyRepository,
	arthaPay domain.ArthaPayClient,
	uow domain.UnitOfWork,
	webhookSecret string,
) *AccountClosureUsecase {
	var lc domain.UserAccountLifecycleRepository
	if r, ok := userRepo.(domain.UserAccountLifecycleRepository); ok {
		lc = r
	}
	return &AccountClosureUsecase{
		userRepo:      userRepo,
		lifecycleRepo: lc,
		sessionRepo:   sessionRepo,
		sessionStore:  sessionStore,
		authZRepo:     authZRepo,
		auditRepo:     auditRepo,
		idemRepo:      idemRepo,
		arthaPay:      arthaPay,
		uow:           uow,
		webhookSecret: strings.TrimSpace(webhookSecret),
	}
}

func (u *AccountClosureUsecase) isArthaPayConfigured() bool {
	if u.arthaPay == nil {
		return false
	}
	if cfgClient, ok := u.arthaPay.(interface{ IsConfigured() bool }); ok {
		return cfgClient.IsConfigured()
	}
	return true
}

func (u *AccountClosureUsecase) CheckEligibility(ctx context.Context) (*ClosureEligibilityResult, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.userRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}
	if u.authZRepo != nil {
		state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, actor.TenantID, actor.UserID)
		if err != nil || state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
			return nil, errs.ErrForbidden
		}
		if !hasAnyPerm(toPermSet(state.Permissions), "ciam:account:close") {
			return nil, fmt.Errorf("%w: missing required permission ciam:account:close", errs.ErrForbidden)
		}
	}
	user, err := u.userRepo.GetByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, errs.ErrNotFound
	}
	cooling := user.CoolingOffUntil != nil && user.CoolingOffUntil.After(time.Now().UTC())
	eligible := true
	reason := ""
	if u.isArthaPayConfigured() {
		var arthaErr error
		eligible, reason, arthaErr = u.arthaPay.CheckClosureEligibility(ctx, actor.UserID)
		if arthaErr != nil {
			return nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, arthaErr)
		}
	} else if strings.TrimSpace(user.WalletRef) != "" {
		return nil, fmt.Errorf("%w: ArthaPay service unavailable to verify active wallet closure eligibility", errs.ErrServiceUnavailable)
	}
	if cooling {
		eligible = false
		reason = "Account is currently within 24h security cooling-off period"
	}
	return &ClosureEligibilityResult{
		Eligible:         eligible,
		Reason:           reason,
		WalletRef:        user.WalletRef,
		CoolingOffActive: cooling,
	}, nil
}

func (u *AccountClosureUsecase) CloseAccount(ctx context.Context) error {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return err
	}
	if actor.MFAVerifiedAt == nil || time.Since(*actor.MFAVerifiedAt) > stepUpMFAMaxAge {
		return fmt.Errorf("%w: closing account requires Step-Up MFA within 5 minutes", errs.ErrStepUpMFARequired)
	}
	if u.userRepo == nil || u.lifecycleRepo == nil {
		return errs.ErrServiceUnavailable
	}

	user, err := u.userRepo.GetByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return errs.ErrNotFound
	}
	now := time.Now().UTC()
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(now) {
		return errs.ErrCoolingOffActive
	}
	if user.Status == "Closed" {
		return fmt.Errorf("%w: account is already closed", errs.ErrConflict)
	}

	if u.isArthaPayConfigured() {
		eligible, reason, err := u.arthaPay.CheckClosureEligibility(ctx, actor.UserID)
		if err != nil {
			return fmt.Errorf("%w: verify ArthaPay closure eligibility: %v", errs.ErrServiceUnavailable, err)
		}
		if !eligible {
			return fmt.Errorf("%w: %s", errs.ErrConflict, nonEmpty(reason, "ArthaPay balance or pending transaction prevents closure"))
		}
	} else if strings.TrimSpace(user.WalletRef) != "" {
		return fmt.Errorf("%w: ArthaPay service unavailable to verify active wallet closure eligibility", errs.ErrServiceUnavailable)
	}

	var sessions []domain.Session
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "ciam:account:close") {
			return fmt.Errorf("%w: missing required permission ciam:account:close", errs.ErrForbidden)
		}
		if u.sessionRepo != nil {
			var listErr error
			sessions, listErr = u.sessionRepo.ListByUserID(txCtx, actor.UserID)
			if listErr != nil {
				return listErr
			}
			if err := u.sessionRepo.RevokeAllByUserID(txCtx, actor.UserID); err != nil {
				return err
			}
		}
		if err := u.lifecycleRepo.EraseUserDEKAndClose(txCtx, actor.UserID, now); err != nil {
			return err
		}
		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       actor.TenantID,
				Timestamp:      now,
				ActorID:        actor.UserID,
				Action:         "account.closed_cryptographic_erasure",
				TargetResource: "iam_user:" + actor.UserID,
				Severity:       "CRITICAL",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"erasedDek":true,"status":"Closed","walletRef":%q}`, user.WalletRef,
				),
			})
		}
		return nil
	})
	if err != nil {
		return err
	}

	if u.sessionStore != nil {
		for _, s := range sessions {
			_ = u.sessionStore.RevokeFamily(ctx, s.FamilyID)
			_ = u.sessionStore.RemoveDeviceSlot(ctx, s.UserID, s.DeviceID)
		}
	}
	return nil
}

func (u *AccountClosureUsecase) HandleArthaPayWebhook(
	ctx context.Context,
	signature, timestampHeader, eventID string,
	rawBody []byte,
) (map[string]any, error) {
	if u.webhookSecret == "" {
		return nil, fmt.Errorf("%w: ArthaPay webhook secret not configured", errs.ErrServiceUnavailable)
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" || strings.TrimSpace(signature) == "" || strings.TrimSpace(timestampHeader) == "" {
		return nil, fmt.Errorf("%w: X-ArthaPay-Signature, X-Timestamp, and X-Event-Id headers required", errs.ErrUnauthorized)
	}

	tsSec, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid X-Timestamp header", errs.ErrUnauthorized)
	}
	now := time.Now().UTC()
	delta := now.Sub(time.Unix(tsSec, 0).UTC())
	if delta < -5*time.Minute || delta > 5*time.Minute {
		return nil, fmt.Errorf("%w: webhook timestamp outside 5-minute replay window", errs.ErrUnauthorized)
	}

	mac := hmac.New(sha256.New, []byte(u.webhookSecret))
	_, _ = mac.Write([]byte(strings.TrimSpace(timestampHeader) + "." + string(rawBody)))
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	gotSig := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(signature)), "sha256=")
	if !hmac.Equal([]byte(expectedSig), []byte(gotSig)) {
		return nil, fmt.Errorf("%w: invalid ArthaPay webhook signature", errs.ErrUnauthorized)
	}

	var payload struct {
		EventType string `json:"eventType"`
		TenantID  string `json:"tenantId"`
		UserID    string `json:"userId"`
		WalletRef string `json:"walletRef"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON webhook payload", errs.ErrValidation)
	}

	reqHash := sha256Hex(string(rawBody))
	idemScope := "arthapay:webhook"
	var result map[string]any
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if u.idemRepo != nil {
			if cached, idemErr := acquireIdempotencyInTx[map[string]any](txCtx, u.idemRepo, idemScope, eventID, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = *cached
				return nil
			}
		}

		if payload.EventType == "wallet.provisioned" && payload.UserID != "" && payload.WalletRef != "" && u.lifecycleRepo != nil {
			if err := u.lifecycleRepo.UpdateWalletRef(txCtx, payload.UserID, payload.WalletRef); err != nil {
				return err
			}
		}
		if u.auditRepo != nil {
			tenantID := nonEmpty(payload.TenantID, "0193a800-0000-7000-8000-000000000001")
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       tenantID,
				Timestamp:      now,
				ActorID:        nonEmpty(payload.UserID, "arthapay-webhook"),
				Action:         "arthapay.webhook." + nonEmpty(payload.EventType, "event"),
				TargetResource: "arthapay_event:" + eventID,
				Severity:       "INFO",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"eventId":%q,"eventType":%q,"userId":%q}`, eventID, payload.EventType, payload.UserID,
				),
			})
		}

		res := map[string]any{
			"eventId":   eventID,
			"processed": true,
			"eventType": payload.EventType,
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, eventID, 200, &res); err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
