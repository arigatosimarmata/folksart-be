package usecases

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type memMFAExtCredRepo struct {
	mu            sync.Mutex
	recoveryUsed  map[string]bool
	recoveryUser  map[string]string
	webAuthnCreds map[string]*domain.WebAuthnCredential
}

func newMemMFAExtCredRepo() *memMFAExtCredRepo {
	return &memMFAExtCredRepo{
		recoveryUsed:  map[string]bool{},
		recoveryUser:  map[string]string{},
		webAuthnCreds: map[string]*domain.WebAuthnCredential{},
	}
}

func (m *memMFAExtCredRepo) CreatePendingRegistration(context.Context, *domain.PendingRegistration) error {
	return nil
}
func (m *memMFAExtCredRepo) GetLatestPendingRegistration(context.Context, string, string, string) (*domain.PendingRegistration, error) {
	return nil, nil
}
func (m *memMFAExtCredRepo) MarkPendingRegistrationVerified(context.Context, string) error {
	return nil
}
func (m *memMFAExtCredRepo) ReservePendingOTPAttempt(context.Context, string, int) error {
	return nil
}
func (m *memMFAExtCredRepo) RecordConsents(context.Context, []domain.UserConsent) error { return nil }
func (m *memMFAExtCredRepo) UpsertTOTPMethod(context.Context, *domain.UserMFAMethod) error {
	return nil
}
func (m *memMFAExtCredRepo) GetTOTPMethod(context.Context, string) (*domain.UserMFAMethod, error) {
	return nil, nil
}
func (m *memMFAExtCredRepo) UpdateTOTPStepAndVerify(context.Context, string, int64) error {
	return nil
}
func (m *memMFAExtCredRepo) AddPasswordHistory(context.Context, string, string) error { return nil }
func (m *memMFAExtCredRepo) ListRecentPasswordHashes(context.Context, string, int) ([]string, error) {
	return nil, nil
}
func (m *memMFAExtCredRepo) CreateCredentialVerification(context.Context, *domain.CredentialVerification) error {
	return nil
}
func (m *memMFAExtCredRepo) GetLatestCredentialVerification(context.Context, string, string) (*domain.CredentialVerification, error) {
	return nil, nil
}
func (m *memMFAExtCredRepo) ReserveCredentialOTPAttempt(context.Context, string, int) error {
	return nil
}
func (m *memMFAExtCredRepo) ConsumeCredentialVerification(context.Context, string) error {
	return nil
}

func (m *memMFAExtCredRepo) ReplaceRecoveryCodes(_ context.Context, userID string, codeHashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, u := range m.recoveryUser {
		if u == userID {
			delete(m.recoveryUser, h)
			delete(m.recoveryUsed, h)
		}
	}
	for _, h := range codeHashes {
		m.recoveryUser[h] = userID
		m.recoveryUsed[h] = false
	}
	return nil
}

func (m *memMFAExtCredRepo) ConsumeRecoveryCode(_ context.Context, userID, codeHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.recoveryUser[codeHash]
	if !ok || u != userID || m.recoveryUsed[codeHash] {
		return false, nil
	}
	m.recoveryUsed[codeHash] = true
	return true, nil
}

func (m *memMFAExtCredRepo) CountUnusedRecoveryCodes(_ context.Context, userID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cnt := 0
	for h, u := range m.recoveryUser {
		if u == userID && !m.recoveryUsed[h] {
			cnt++
		}
	}
	return cnt, nil
}

func (m *memMFAExtCredRepo) CreateWebAuthnCredential(_ context.Context, cred *domain.WebAuthnCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *cred
	m.webAuthnCreds[cred.ID] = &cp
	return nil
}

func (m *memMFAExtCredRepo) ListWebAuthnCredentials(_ context.Context, userID string) ([]domain.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.WebAuthnCredential
	for _, c := range m.webAuthnCreds {
		if c.UserID == userID {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (m *memMFAExtCredRepo) GetWebAuthnCredentialByCredID(_ context.Context, userID, credID string) (*domain.WebAuthnCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.webAuthnCreds {
		if c.UserID == userID && c.CredentialID == credID {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *memMFAExtCredRepo) UpdateWebAuthnSignCounter(_ context.Context, id string, newCounter uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.webAuthnCreds[id]; ok {
		c.SignCounter = newCounter
	}
	return nil
}

func (m *memMFAExtCredRepo) DeleteWebAuthnCredential(_ context.Context, userID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.webAuthnCreds[id]; ok && c.UserID == userID {
		delete(m.webAuthnCreds, id)
	}
	return nil
}

func TestMFAPhase2RecoveryCodesAndWebAuthnPasskeys(t *testing.T) {
	mr := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = cli.Close() })
	sessStore := redis.NewSessionStore(cli)

	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-1": {ID: "usr-1", TenantID: "ten-1", Username: "alice", Name: "Alice"},
		},
	}
	credRepo := newMemMFAExtCredRepo()
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-key-32bytes-minimum!!", "")
	uc := NewMFAPhase2Usecase(userRepo, credRepo, sessStore, opaqueMgr, &mockUnitOfWork{})

	// 1. Recovery codes: generate 10, consume once, replay fails
	codes, err := uc.GenerateRecoveryCodes(context.Background(), "usr-1")
	if err != nil || len(codes) != 10 {
		t.Fatalf("expected 10 recovery codes, got len=%d err=%v", len(codes), err)
	}
	rcHash := opaqueMgr.HashToken(canonicalRecoveryInput("usr-1", codes[0]))
	if ok, err := credRepo.ConsumeRecoveryCode(context.Background(), "usr-1", rcHash); err != nil || !ok {
		t.Fatalf("expected recovery code %s to consume successfully, err=%v", codes[0], err)
	}
	if ok, _ := credRepo.ConsumeRecoveryCode(context.Background(), "usr-1", rcHash); ok {
		t.Fatalf("expected replay of single-use recovery code to fail")
	}
	summary, err := uc.ListMFAMethods(context.Background(), "usr-1")
	if err != nil || summary.RecoveryCodesRemaining != 9 {
		t.Fatalf("expected 9 remaining recovery codes, got %+v err=%v", summary, err)
	}

	// 2. WebAuthn ECDSA P-256 registration & assertion + sign-counter replay protection
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	regBegin, err := uc.BeginWebAuthnRegistration(context.Background(), "usr-1", "localhost", "FolksArt")
	if err != nil || regBegin.ChallengeID == "" {
		t.Fatalf("begin webauthn register failed: %v", err)
	}
	regClientData, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": regBegin.Challenge,
		"origin":    "http://localhost:8767",
	})
	cred, err := uc.FinishWebAuthnRegistration(
		context.Background(),
		"usr-1",
		regBegin.ChallengeID,
		"MacBook Touch ID",
		"cred-abc-123",
		base64.RawURLEncoding.EncodeToString(regClientData),
		base64.StdEncoding.EncodeToString(spki),
		"http://localhost:8767",
	)
	if err != nil || cred == nil || cred.Label != "MacBook Touch ID" {
		t.Fatalf("finish webauthn register failed: %+v err=%v", cred, err)
	}

	signAssertion := func(challenge string, signCount uint32) (string, string, string) {
		cd, _ := json.Marshal(map[string]string{
			"type":      "webauthn.get",
			"challenge": challenge,
			"origin":    "http://localhost:8767",
		})
		cdB64 := base64.RawURLEncoding.EncodeToString(cd)
		rpHash := sha256.Sum256([]byte("localhost"))
		authData := make([]byte, 37)
		copy(authData[:32], rpHash[:])
		authData[32] = 0x05 // UP + UV
		binary.BigEndian.PutUint32(authData[33:37], signCount)
		cdHash := sha256.Sum256(cd)
		digest := sha256.Sum256(append(authData, cdHash[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return cdB64, base64.RawURLEncoding.EncodeToString(authData), base64.RawURLEncoding.EncodeToString(sig)
	}

	assertBegin1, err := uc.BeginWebAuthnAssertion(context.Background(), "usr-1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cd1, ad1, sig1 := signAssertion(assertBegin1.Challenge, 5)
	if err := uc.FinishWebAuthnAssertion(context.Background(), "usr-1", "sess-1", assertBegin1.ChallengeID, "cred-abc-123", cd1, ad1, sig1, "http://localhost:8767"); err != nil {
		t.Fatalf("valid WebAuthn assertion failed: %v", err)
	}
	if !mr.Exists("sess:mfa:sess-1") {
		t.Fatalf("expected session MFA marked in Redis after passkey assertion")
	}

	// Replayed lower sign counter (<= 5) rejected
	assertBegin2, err := uc.BeginWebAuthnAssertion(context.Background(), "usr-1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cd2, ad2, sig2 := signAssertion(assertBegin2.Challenge, 3)
	if err := uc.FinishWebAuthnAssertion(context.Background(), "usr-1", "sess-1", assertBegin2.ChallengeID, "cred-abc-123", cd2, ad2, sig2, "http://localhost:8767"); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected WebAuthn sign counter replay rejected 401, got %v", err)
	}
}
