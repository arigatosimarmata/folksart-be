package usecases

import (
	"context"
	"errors"
	"testing"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func TestRegisterAndVerifyPersistsEncryptedPhoneAndSupportsPhoneLogin(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	kms, _ := security.NewLocalKMS("test-kms-master-secret")
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	hasher := security.NewArgon2Hasher(security.Argon2Params{
		MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxConcurrency: 4,
	}, nil)
	blindKey := []byte("test-blind-key-32-bytes-long!!!!")

	userRepo := &memUserV1Repo{users: map[string]*domain.IAMUser{}}
	tenantRepo := newMemTenantRepo()
	sessRepo := newMemSessionV1Repo()
	credRepo := newMemCredRepo()
	authZRepo := &memAuthZRepo{states: map[string]*domain.MemberAuthZState{}}
	tenantRepo.authZRepo = authZRepo
	otpSender := &memOTPSender{}
	authZUC := NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)

	uc := NewAuthV1Usecase(AuthV1Deps{
		SecCfg: config.SecurityConfig{
			DefaultTenantSlug:     "folksart_consumer",
			AccessTokenTTL:        15 * time.Minute,
			RefreshIdleTTL:        7 * 24 * time.Hour,
			RefreshAbsoluteTTL:    30 * 24 * time.Hour,
			RTRGraceWindow:        10 * time.Second,
			LimitedRevokeTTL:      3 * time.Minute,
			LimitedRevokeDailyMax: 3,
			CoolingOffDuration:    24 * time.Hour,
			MaxLoginFailures:      5,
			LockoutDuration:       15 * time.Minute,
		},
		UserRepo:       userRepo,
		TenantRepo:     tenantRepo,
		SessionRepo:    sessRepo,
		CredRepo:       credRepo,
		AuthZRepo:      authZRepo,
		OutboxRepo:     &memOutboxRepo{},
		IdemRepo:       &memIdemRepo{},
		UoW:            &memUoW{},
		SessionStore:   sessStore,
		OTPSender:      otpSender,
		Hasher:         hasher,
		OpaqueMgr:      opaqueMgr,
		KMS:            kms,
		BlindIndexKey:  blindKey,
		AuthZEvaluator: authZUC,
	})

	ctx := context.Background()

	// 1. Invalid phone format rejected with ErrValidation
	err := uc.Register(ctx, domain.RegisterRequestInput{
		TenantSlug: "folksart_consumer",
		Name:       "Phone User",
		Email:      "phone.user@folksart.test",
		Phone:      "081234567890", // non-E.164
		Password:   "Str0ng!Pass#2026",
		Channel:    "email",
		DeviceID:   "dev-phone-1",
		AcceptTOS:  true,
		TOSVersion: "2026-12",
	})
	if !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected ErrValidation for non-E.164 phone, got %v", err)
	}

	// 2. Valid E.164 phone -> Register & Verify persists encrypted phone + blind index
	if err := uc.Register(ctx, domain.RegisterRequestInput{
		TenantSlug: "folksart_consumer",
		Name:       "Phone User",
		Email:      "phone.user@folksart.test",
		Phone:      "+6281234567890",
		Password:   "Str0ng!Pass#2026",
		Channel:    "email",
		DeviceID:   "dev-phone-1",
		AcceptTOS:  true,
		TOSVersion: "2026-12",
	}); err != nil {
		t.Fatalf("Register with valid phone failed: %v", err)
	}
	otpSender.mu.Lock()
	otpCode := otpSender.lastCode
	otpSender.lastCode = ""
	otpSender.mu.Unlock()
	if otpCode == "" {
		t.Fatal("expected registration OTP dispatched")
	}

	tok, err := uc.VerifyRegistration(ctx, domain.VerifyRegistrationInput{
		TenantSlug: "folksart_consumer",
		Contact:    "phone.user@folksart.test",
		OTPCode:    otpCode,
		DeviceID:   "dev-phone-1",
		DeviceName: "Test Phone",
		DeviceType: "android",
	})
	if err != nil {
		t.Fatalf("VerifyRegistration failed: %v", err)
	}

	stored := userRepo.users[tok.User.ID]
	if stored == nil || stored.PhoneEnc == "" || stored.PhoneBlindIdx != security.BlindIndex(blindKey, "+6281234567890") {
		t.Fatalf("expected PhoneEnc and PhoneBlindIdx persisted, got %+v", stored)
	}
	if stored.PhoneEnc == "+6281234567890" {
		t.Fatal("PhoneEnc must be encrypted, not plaintext")
	}

	me, err := uc.Me(ctx, tok.User.ID, tok.User.TenantID)
	if err != nil || me.Phone != "+6281234567890" {
		t.Fatalf("expected decrypted phone from Me(), got %+v err=%v", me, err)
	}

	// 3. Login works with phone as identifier
	loginTok, err := uc.Login(ctx, domain.LoginV1Input{
		TenantSlug: "folksart_consumer",
		Identifier: "+6281234567890",
		Password:   "Str0ng!Pass#2026",
		DeviceID:   "dev-phone-2",
		DeviceName: "Second Device",
		DeviceType: "web",
	})
	if err != nil || loginTok.AccessToken == "" || loginTok.User.ID != tok.User.ID {
		t.Fatalf("expected Login by phone identifier to succeed, got %+v err=%v", loginTok, err)
	}

	// 4. Duplicate phone with different email returns nil silently (anti-enumeration) without sending OTP
	if err := uc.Register(ctx, domain.RegisterRequestInput{
		TenantSlug: "folksart_consumer",
		Name:       "Dup Phone User",
		Email:      "other.user@folksart.test",
		Phone:      "+6281234567890",
		Password:   "Str0ng!Pass#2026",
		Channel:    "email",
		DeviceID:   "dev-phone-3",
		AcceptTOS:  true,
		TOSVersion: "2026-12",
	}); err != nil {
		t.Fatalf("expected anti-enumeration nil for duplicate phone, got %v", err)
	}
	otpSender.mu.Lock()
	dupSent := otpSender.lastCode
	otpSender.mu.Unlock()
	if dupSent != "" {
		t.Fatalf("expected no OTP dispatched for already-registered phone, got %q", dupSent)
	}
}
