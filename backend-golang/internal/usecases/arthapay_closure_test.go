package usecases

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type memWalletOutboxRepo struct {
	mu      sync.Mutex
	events  []*domain.OutboxEvent
	dlqIDs  []string
	sentIDs []string
}

func (m *memWalletOutboxRepo) ClaimNextWalletEvent(_ context.Context, _ string, _ time.Duration) (*domain.OutboxEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ev := range m.events {
		if ev.EventType == "wallet.provision" && (ev.Status == "pending" || ev.Status == "processing") && !ev.NextRetryAt.After(time.Now().UTC().Add(time.Millisecond)) {
			ev.Status = "processing"
			cp := *ev
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memWalletOutboxRepo) MarkOutboxSent(_ context.Context, id, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ev := range m.events {
		if ev.ID == id {
			ev.Status = "sent"
			m.sentIDs = append(m.sentIDs, id)
		}
	}
	return nil
}

func (m *memWalletOutboxRepo) RetryOrDLQOutboxEvent(_ context.Context, id, _ string, maxRetries int, retryAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ev := range m.events {
		if ev.ID == id {
			ev.RetryCount++
			if ev.RetryCount >= maxRetries {
				ev.Status = "dlq"
				m.dlqIDs = append(m.dlqIDs, id)
				return true, nil
			}
			ev.Status = "pending"
			ev.NextRetryAt = retryAt
			return false, nil
		}
	}
	return false, nil
}

type memLifecycleUserRepo struct {
	*mockUserRepo
	erased map[string]bool
}

func (m *memLifecycleUserRepo) UpdateWalletRef(_ context.Context, userID, walletRef string) error {
	if u, ok := m.users[userID]; ok {
		u.WalletRef = walletRef
	}
	return nil
}

func (m *memLifecycleUserRepo) EraseUserDEKAndClose(_ context.Context, userID string, _ time.Time) error {
	if u, ok := m.users[userID]; ok {
		u.Status = "Closed"
		u.UserDEKKMSRef = ""
		m.erased[userID] = true
	}
	return nil
}

type stubArthaPayClient struct {
	provisionFn func(ctx context.Context, tenantID, userID, idemKey, currency string) (string, bool, error)
	statusFn    func(ctx context.Context, userID string) (bool, string, error)
	eligFn      func(ctx context.Context, userID string) (bool, string, error)
}

func (s *stubArthaPayClient) CreateWallet(context.Context, string, string) error { return nil }
func (s *stubArthaPayClient) ProvisionWallet(ctx context.Context, tenantID, userID, idemKey, currency string) (string, bool, error) {
	return s.provisionFn(ctx, tenantID, userID, idemKey, currency)
}
func (s *stubArthaPayClient) GetWalletStatus(ctx context.Context, userID string) (bool, string, error) {
	return s.statusFn(ctx, userID)
}
func (s *stubArthaPayClient) CheckClosureEligibility(ctx context.Context, userID string) (bool, string, error) {
	return s.eligFn(ctx, userID)
}

func TestWalletOutboxProvisionReconciliationAndDLQ(t *testing.T) {
	userRepo := &memLifecycleUserRepo{
		mockUserRepo: &mockUserRepo{users: map[string]*domain.IAMUser{"usr-w1": {ID: "usr-w1", TenantID: "ten-1"}}},
		erased:       map[string]bool{},
	}
	outbox := &memWalletOutboxRepo{
		events: []*domain.OutboxEvent{{
			ID: "ev-1", TenantID: "ten-1", AggregateID: "usr-w1", EventType: "wallet.provision",
			IdempotencyKey: "idem-w1", PayloadJSON: `{"user_id":"usr-w1","tenant_id":"ten-1","currency":"IDR"}`,
			Status: "pending", NextRetryAt: time.Now().UTC().Add(-time.Second),
		}},
	}
	reconciled := false
	client := &stubArthaPayClient{
		provisionFn: func(context.Context, string, string, string, string) (string, bool, error) {
			return "", true, errors.New("gateway timeout")
		},
		statusFn: func(context.Context, string) (bool, string, error) {
			reconciled = true
			return true, "wallet-ap-999", nil
		},
	}
	uc := NewWalletOutboxUsecase(outbox, userRepo, client)
	processed, err := uc.ProcessNext(context.Background(), "worker-1")
	if err != nil || !processed || !reconciled {
		t.Fatalf("expected ambiguous timeout reconciled via GET /wallet/status, processed=%v reconciled=%v err=%v", processed, reconciled, err)
	}
	if userRepo.users["usr-w1"].WalletRef != "wallet-ap-999" || outbox.events[0].Status != "sent" {
		t.Fatalf("expected wallet_ref updated and outbox sent, got ref=%s status=%s", userRepo.users["usr-w1"].WalletRef, outbox.events[0].Status)
	}

	// Permanent failure exhausts retries to DLQ
	outbox2 := &memWalletOutboxRepo{
		events: []*domain.OutboxEvent{{
			ID: "ev-2", TenantID: "ten-1", AggregateID: "usr-w1", EventType: "wallet.provision",
			IdempotencyKey: "idem-w2", PayloadJSON: `{"user_id":"usr-w1"}`, Status: "pending",
			RetryCount: 4, NextRetryAt: time.Now().UTC().Add(-time.Second),
		}},
	}
	failClient := &stubArthaPayClient{
		provisionFn: func(context.Context, string, string, string, string) (string, bool, error) {
			return "", false, errors.New("bad request")
		},
		statusFn: func(context.Context, string) (bool, string, error) { return false, "", nil },
	}
	uc2 := NewWalletOutboxUsecase(outbox2, userRepo, failClient)
	_, err = uc2.ProcessNext(context.Background(), "worker-1")
	if err == nil || outbox2.events[0].Status != "dlq" {
		t.Fatalf("expected event moved to DLQ after 5th retry, got status=%s err=%v", outbox2.events[0].Status, err)
	}
}

func TestArthaPayWebhookAndAccountClosureDEKErasure(t *testing.T) {
	userRepo := &memLifecycleUserRepo{
		mockUserRepo: &mockUserRepo{users: map[string]*domain.IAMUser{
			"usr-c1": {ID: "usr-c1", TenantID: "ten-1", Status: "Active", WalletRef: "wallet-123", UserDEKKMSRef: "kms://dek-1"},
		}},
		erased: map[string]bool{},
	}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-c1": {
				MembershipID: "mem-c1", TenantID: "ten-1", UserID: "usr-c1",
				TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:account:close"},
			},
		},
	}
	auditRepo := &mockAuditRepo{}
	idemRepo := &memIdemRepo{}
	eligible := false
	client := &stubArthaPayClient{
		eligFn: func(context.Context, string) (bool, string, error) {
			if !eligible {
				return false, "Active balance Rp 50.000 prevents closure", nil
			}
			return true, "", nil
		},
	}
	secret := "ap-webhook-secret"
	uc := NewAccountClosureUsecase(userRepo, nil, nil, authZRepo, auditRepo, idemRepo, client, &mockUnitOfWork{}, secret)

	// 1. Webhook signature, timestamp replay window, and deduplication
	body := []byte(`{"eventType":"wallet.frozen","tenantId":"ten-1","userId":"usr-c1"}`)
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts + "." + string(body)))
	sig := hex.EncodeToString(mac.Sum(nil))

	if _, err := uc.HandleArthaPayWebhook(context.Background(), "bad-sig", ts, "evt-1", body); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected 401 on invalid webhook signature, got %v", err)
	}
	oldTS := fmt.Sprintf("%d", time.Now().UTC().Add(-10*time.Minute).Unix())
	if _, err := uc.HandleArthaPayWebhook(context.Background(), sig, oldTS, "evt-1", body); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected 401 on stale webhook timestamp, got %v", err)
	}
	wh1, err := uc.HandleArthaPayWebhook(context.Background(), "sha256="+sig, ts, "evt-1", body)
	if err != nil || wh1["processed"] != true {
		t.Fatalf("expected processed webhook, got %+v err=%v", wh1, err)
	}
	wh2, err := uc.HandleArthaPayWebhook(context.Background(), "sha256="+sig, ts, "evt-1", body)
	if err != nil || wh2["processed"] != true || len(auditRepo.storedLogs) != 1 {
		t.Fatalf("expected idempotent webhook replay without second audit row, got %+v logs=%d err=%v", wh2, len(auditRepo.storedLogs), err)
	}

	// 2. Account closure Step-Up MFA + ArthaPay eligibility + DEK erasure
	noMFACtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-c1"})
	if err := uc.CloseAccount(noMFACtx); !errors.Is(err, errs.ErrStepUpMFARequired) {
		t.Fatalf("expected STEP_UP_MFA_REQUIRED without fresh MFA, got %v", err)
	}
	fresh := time.Now().UTC().Add(-1 * time.Minute)
	freshCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-c1", MFAVerifiedAt: &fresh})
	if err := uc.CloseAccount(freshCtx); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected 409 conflict when ArthaPay wallet ineligible, got %v", err)
	}

	eligible = true
	if err := uc.CloseAccount(freshCtx); err != nil {
		t.Fatalf("expected account close + DEK erasure to succeed, got %v", err)
	}
	if !userRepo.erased["usr-c1"] || userRepo.users["usr-c1"].Status != "Closed" || userRepo.users["usr-c1"].UserDEKKMSRef != "" {
		t.Fatalf("expected user DEK erased & status Closed")
	}
	if len(auditRepo.storedLogs) < 2 {
		t.Fatalf("expected immutable closure audit log preserved alongside webhook audit")
	}
}

type unconfiguredArthaPayStub struct{}

func (u *unconfiguredArthaPayStub) IsConfigured() bool                              { return false }
func (u *unconfiguredArthaPayStub) CreateWallet(context.Context, string, string) error { return nil }
func (u *unconfiguredArthaPayStub) ProvisionWallet(context.Context, string, string, string, string) (string, bool, error) {
	return "", true, errors.New("not configured")
}
func (u *unconfiguredArthaPayStub) GetWalletStatus(context.Context, string) (bool, string, error) {
	return false, "", errors.New("not configured")
}
func (u *unconfiguredArthaPayStub) CheckClosureEligibility(context.Context, string) (bool, string, error) {
	return false, "", errors.New("ARTHAPAY_BASE_URL is not configured")
}

func TestAccountClosureWithoutArthaPayNoWalletAllowedVsWithWalletFailClosed(t *testing.T) {
	coolingUntil := time.Now().UTC().Add(2 * time.Hour)
	userRepo := &memLifecycleUserRepo{
		mockUserRepo: &mockUserRepo{users: map[string]*domain.IAMUser{
			"usr-nowallet":      {ID: "usr-nowallet", TenantID: "ten-1", Status: "Active", WalletRef: "", UserDEKKMSRef: "kms://dek-1"},
			"usr-nowallet-cool": {ID: "usr-nowallet-cool", TenantID: "ten-1", Status: "Active", WalletRef: "", CoolingOffUntil: &coolingUntil, UserDEKKMSRef: "kms://dek-2"},
			"usr-withwallet":    {ID: "usr-withwallet", TenantID: "ten-1", Status: "Active", WalletRef: "wallet-999", UserDEKKMSRef: "kms://dek-3"},
		}},
		erased: map[string]bool{},
	}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-nowallet": {
				MembershipID: "mem-nw", TenantID: "ten-1", UserID: "usr-nowallet",
				TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:account:close"},
			},
			"ten-1:usr-nowallet-cool": {
				MembershipID: "mem-nwc", TenantID: "ten-1", UserID: "usr-nowallet-cool",
				TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:account:close"},
			},
			"ten-1:usr-withwallet": {
				MembershipID: "mem-ww", TenantID: "ten-1", UserID: "usr-withwallet",
				TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:account:close"},
			},
		},
	}
	auditRepo := &mockAuditRepo{}
	uc := NewAccountClosureUsecase(userRepo, nil, nil, authZRepo, auditRepo, &memIdemRepo{}, &unconfiguredArthaPayStub{}, &mockUnitOfWork{}, "")
	fresh := time.Now().UTC().Add(-1 * time.Minute)

	// 1. User without wallet_ref: CheckEligibility returns eligible=true, CloseAccount closes + erases DEK
	noWalletCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-nowallet", MFAVerifiedAt: &fresh})
	elig, err := uc.CheckEligibility(noWalletCtx)
	if err != nil || !elig.Eligible || elig.CoolingOffActive {
		t.Fatalf("expected eligible=true for no-wallet user without ArthaPay, got %+v err=%v", elig, err)
	}
	if err := uc.CloseAccount(noWalletCtx); err != nil {
		t.Fatalf("expected CloseAccount success for no-wallet user without ArthaPay, got %v", err)
	}
	if !userRepo.erased["usr-nowallet"] || userRepo.users["usr-nowallet"].Status != "Closed" {
		t.Fatalf("expected DEK erased and user Closed")
	}

	// 2. Cooling-off still blocks no-wallet user
	coolCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-nowallet-cool", MFAVerifiedAt: &fresh})
	eligCool, err := uc.CheckEligibility(coolCtx)
	if err != nil || eligCool.Eligible || !eligCool.CoolingOffActive {
		t.Fatalf("expected coolingOff to block no-wallet closure eligibility, got %+v err=%v", eligCool, err)
	}
	if err := uc.CloseAccount(coolCtx); !errors.Is(err, errs.ErrCoolingOffActive) {
		t.Fatalf("expected ErrCoolingOffActive, got %v", err)
	}

	// 3. User with existing wallet_ref: still fail-closed 503 when ArthaPay is unconfigured
	walletCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-withwallet", MFAVerifiedAt: &fresh})
	if _, err := uc.CheckEligibility(walletCtx); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected 503 ErrServiceUnavailable for user with wallet_ref, got %v", err)
	}
	if err := uc.CloseAccount(walletCtx); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected 503 ErrServiceUnavailable on CloseAccount with wallet_ref, got %v", err)
	}
}
