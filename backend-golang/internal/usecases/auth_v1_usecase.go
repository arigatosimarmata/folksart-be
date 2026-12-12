package usecases

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
	"github.com/google/uuid"
)

type AuthV1Deps struct {
	SecCfg         config.SecurityConfig
	UserRepo       domain.UserRepository
	TenantRepo     domain.TenantRepository
	SessionRepo    domain.SessionRepository
	CredRepo       domain.CredentialRepository
	AuthZRepo      domain.AuthZRepository
	OutboxRepo     domain.OutboxRepository
	IdemRepo       domain.IdempotencyRepository
	UoW            domain.UnitOfWork
	SessionStore   domain.SessionStore
	OTPSender      domain.OTPSender
	OTPRateLimiter domain.RateLimiter
	Hasher         *security.Argon2Hasher
	OpaqueMgr      *security.OpaqueTokenManager
	KMS            security.KMSProvider
	BlindIndexKey  []byte
	AuthZEvaluator domain.AuthZEvaluator
}

type authV1Usecase struct {
	d AuthV1Deps
}

func NewAuthV1Usecase(deps AuthV1Deps) domain.AuthV1Usecase {
	return &authV1Usecase{d: deps}
}

type pendingRegPayload struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Phone        string `json:"phone,omitempty"`
	PasswordHash string `json:"password_hash"`
	TOSVersion   string `json:"tos_version"`
	IPAddress    string `json:"ip_address"`
}

const (
	maxOTPAttempts        = 5
	registrationReplayTTL = 30 * time.Second
)

var e164Contact = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)

func isEmailContact(contact string) bool {
	address, err := mail.ParseAddress(contact)
	return err == nil && address.Address == contact
}

func (u *authV1Usecase) allowOTPSend(ctx context.Context, scope, subject string) (bool, error) {
	if u.d.OTPRateLimiter == nil {
		return true, nil
	}
	allowed, _, err := u.d.OTPRateLimiter.Allow(ctx, scope, subject, 1, time.Minute)
	return allowed, err
}

func newUUIDv7String() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

func generateSixDigitOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func (u *authV1Usecase) resolveTenant(ctx context.Context, slug string) (*domain.Tenant, error) {
	if strings.TrimSpace(slug) == "" {
		slug = u.d.SecCfg.DefaultTenantSlug
	}
	if slug == "" {
		slug = "folksart_consumer"
	}
	t, err := u.d.TenantRepo.GetTenantBySlug(ctx, slug)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, fmt.Errorf("%w: tenant %q not found", errs.ErrNotFound, slug)
	}
	if t.Status != "active" {
		return nil, fmt.Errorf("%w: tenant is suspended", errs.ErrForbidden)
	}
	return t, nil
}

// Register implements anti-enumeration (always nil -> 202), anti-squatting (non-unique pending_registrations),
// breached password checks, and synchronous failover OTP without storing plaintext OTP in outbox_events.
func (u *authV1Usecase) Register(ctx context.Context, in domain.RegisterRequestInput) error {
	if !in.AcceptTOS {
		return fmt.Errorf("%w: terms of service consent required", errs.ErrValidation)
	}
	if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.Email) == "" || strings.TrimSpace(in.DeviceID) == "" {
		return fmt.Errorf("%w: name, email, and device_id are required", errs.ErrValidation)
	}
	if err := security.ValidatePasswordPolicy(in.Password); err != nil {
		return err
	}

	channel := strings.ToLower(strings.TrimSpace(in.Channel))
	contact := strings.ToLower(strings.TrimSpace(in.Email))
	if (channel != "" && channel != "email") || !isEmailContact(contact) {
		return fmt.Errorf("%w: registration requires verification of a valid email address", errs.ErrValidation)
	}
	phone := strings.TrimSpace(in.Phone)
	if phone != "" && !e164Contact.MatchString(phone) {
		return fmt.Errorf("%w: phone must be in E.164 format", errs.ErrValidation)
	}
	tenant, err := u.resolveTenant(ctx, in.TenantSlug)
	if err != nil {
		return err
	}
	contactBlind := security.BlindIndex(u.d.BlindIndexKey, contact)
	// A different device's pending registration cannot reserve ownership of an email address.
	allowed, err := u.allowOTPSend(ctx, "register_otp", tenant.ID+":"+contactBlind+":"+sha256Hex(in.DeviceID))
	if err != nil || !allowed {
		return err
	}

	// Anti-enumeration (SEC-01): if account already exists, return nil silently (202 Accepted)
	existing, err := u.d.UserRepo.GetByEmailBlindIdx(ctx, contactBlind)
	if err != nil {
		return err
	}
	if existing != nil {
		return nil
	}
	if phone != "" {
		existingPhone, err := u.d.UserRepo.GetByPhoneBlindIdx(ctx, security.BlindIndex(u.d.BlindIndexKey, phone))
		if err != nil {
			return err
		}
		if existingPhone != nil {
			return nil
		}
	}

	pwdHash, err := u.d.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	dek, wrappedRef, err := u.d.KMS.GenerateWrappedDEK(ctx)
	if err != nil {
		return err
	}
	rawPayload, _ := json.Marshal(pendingRegPayload{
		Name:         strings.TrimSpace(in.Name),
		Email:        contact,
		Phone:        phone,
		PasswordHash: pwdHash,
		TOSVersion:   nonEmpty(in.TOSVersion, "2026-12"),
		IPAddress:    in.IPAddress,
	})
	encPayload, err := security.EncryptPII(dek, string(rawPayload))
	if err != nil {
		return err
	}

	otpCode, err := generateSixDigitOTP()
	if err != nil {
		return err
	}
	otpHash := u.d.OpaqueMgr.HashToken("reg:" + contact + ":" + otpCode)
	reg := &domain.PendingRegistration{
		ID:                newUUIDv7String(),
		TenantID:          tenant.ID,
		NormalizedContact: contact,
		ContactBlindIdx:   contactBlind,
		Channel:           "email",
		OTPHash:           otpHash,
		DeviceID:          in.DeviceID,
		PayloadEnc:        wrappedRef + "|" + encPayload,
		ExpiresAt:         time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:         time.Now().UTC(),
	}

	if err := u.d.CredRepo.CreatePendingRegistration(ctx, reg); err != nil {
		return err
	}

	// Synchronous OTP delivery with primary->backup failover; zero plaintext OTP in DB/outbox (SEC-09).
	return u.d.OTPSender.SendOTP(ctx, "email", contact, otpCode, "register")
}

func (u *authV1Usecase) VerifyRegistration(ctx context.Context, in domain.VerifyRegistrationInput) (*domain.TokenResponse, error) {
	if strings.TrimSpace(in.Contact) == "" || strings.TrimSpace(in.OTPCode) == "" || strings.TrimSpace(in.DeviceID) == "" {
		return nil, fmt.Errorf("%w: contact, otp_code, and device_id are required", errs.ErrValidation)
	}
	tenant, err := u.resolveTenant(ctx, in.TenantSlug)
	if err != nil {
		return nil, err
	}

	contact := strings.ToLower(strings.TrimSpace(in.Contact))
	contactBlind := security.BlindIndex(u.d.BlindIndexKey, contact)
	reg, err := u.d.CredRepo.GetLatestPendingRegistration(ctx, tenant.ID, contactBlind, in.DeviceID)
	if err != nil {
		return nil, err
	}
	if reg == nil || reg.Channel != "email" || reg.ExpiresAt.Before(time.Now().UTC()) {
		return nil, fmt.Errorf("%w: invalid or expired registration verification", errs.ErrUnauthorized)
	}
	if reg.VerifiedAt == nil {
		if err := u.d.CredRepo.ReservePendingOTPAttempt(ctx, reg.ID, maxOTPAttempts); err != nil {
			return nil, err
		}
	} else if in.IdempotencyKey == "" || u.d.IdemRepo == nil || time.Since(*reg.VerifiedAt) > registrationReplayTTL {
		return nil, errs.ErrUnauthorized
	} else if u.d.OTPRateLimiter != nil {
		allowed, _, err := u.d.OTPRateLimiter.Allow(ctx, "register_otp_replay", reg.ID, maxOTPAttempts, registrationReplayTTL)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, errs.ErrUnauthorized
		}
	}

	expectedHash := u.d.OpaqueMgr.HashToken("reg:" + contact + ":" + strings.TrimSpace(in.OTPCode))
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(reg.OTPHash)) != 1 {
		return nil, fmt.Errorf("%w: invalid OTP code", errs.ErrUnauthorized)
	}

	parts := strings.SplitN(reg.PayloadEnc, "|", 2)
	if len(parts) != 2 {
		return nil, errs.ErrInternal
	}
	tempDEK, err := u.d.KMS.UnwrapDEK(ctx, parts[0])
	if err != nil {
		return nil, err
	}
	idemScope := fmt.Sprintf("%s:%s:POST:/api/v1/auth/register/verify", tenant.ID, contactBlind)
	reqHash := sha256Hex(reg.ID + ":" + reg.OTPHash)
	idemKey := nonEmpty(in.IdempotencyKey, reg.ID)
	if reg.VerifiedAt != nil {
		var replay *domain.TokenResponse
		err := u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
			rec, acquired, err := u.d.IdemRepo.Acquire(txCtx, idemScope, idemKey, reqHash, registrationReplayTTL)
			if err != nil {
				return err
			}
			if acquired {
				return errs.ErrUnauthorized
			}
			replay, err = readRegistrationReplay(rec, reqHash, tempDEK)
			return err
		})
		if err != nil {
			return nil, err
		}
		return u.checkRegistrationReplay(ctx, replay)
	}
	plainJSON, err := security.DecryptPII(tempDEK, parts[1])
	if err != nil {
		return nil, err
	}
	var payload pendingRegPayload
	if err := json.Unmarshal([]byte(plainJSON), &payload); err != nil {
		return nil, err
	}

	emailBlind := security.BlindIndex(u.d.BlindIndexKey, payload.Email)
	if payload.Email != contact {
		return nil, errs.ErrUnauthorized
	}

	userDEK, userDEKRef, err := u.d.KMS.GenerateWrappedDEK(ctx)
	if err != nil {
		return nil, err
	}
	emailEnc, err := security.EncryptPII(userDEK, payload.Email)
	if err != nil {
		return nil, err
	}
	var phoneBlind, phoneEnc string
	if payload.Phone != "" {
		phoneBlind = security.BlindIndex(u.d.BlindIndexKey, payload.Phone)
		phoneEnc, err = security.EncryptPII(userDEK, payload.Phone)
		if err != nil {
			return nil, err
		}
	}

	rawAccess, accessHash, err := u.d.OpaqueMgr.GenerateAccessToken()
	if err != nil {
		return nil, err
	}
	rawRefresh, refreshHash, err := u.d.OpaqueMgr.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	userID := newUUIDv7String()
	membershipID := newUUIDv7String()
	sessionID := newUUIDv7String()
	familyID := newUUIDv7String()

	user := &domain.IAMUser{
		ID:              userID,
		DefaultTenantID: tenant.ID,
		TenantID:        tenant.ID,
		Name:            payload.Name,
		Username:        buildUsername(payload.Name, userID),
		Email:           payload.Email,
		EmailBlindIdx:   emailBlind,
		EmailEnc:        emailEnc,
		Phone:           payload.Phone,
		PhoneBlindIdx:   phoneBlind,
		PhoneEnc:        phoneEnc,
		PasswordHash:    payload.PasswordHash,
		UserType:        "customer",
		Status:          "Active",
		KYCStatus:       "Pending",
		Department:      "External",
		UserDEKKMSRef:   userDEKRef,
		IsVerified:      true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	accessTTL := nonZeroDuration(u.d.SecCfg.AccessTokenTTL, 15*time.Minute)
	refreshAbsTTL := nonZeroDuration(u.d.SecCfg.RefreshAbsoluteTTL, 30*24*time.Hour)
	refreshIdleTTL := nonZeroDuration(u.d.SecCfg.RefreshIdleTTL, 7*24*time.Hour)

	sess := &domain.Session{
		ID:               sessionID,
		CreatedAt:        now,
		TenantID:         tenant.ID,
		UserID:           userID,
		ActorType:        "customer",
		FamilyID:         familyID,
		DeviceID:         in.DeviceID,
		Device:           nonEmpty(in.DeviceName, "Mobile/Web Client"),
		DeviceType:       normalizeDeviceType(in.DeviceType),
		IPAddress:        nonEmpty(in.IPAddress, "127.0.0.1"),
		AccessTokenHash:  accessHash,
		RefreshTokenHash: refreshHash,
		IdleExpiresAt:    now.Add(refreshIdleTTL),
		LastActiveAt:     now,
		ExpiresAt:        now.Add(refreshAbsTTL),
	}

	var replayResp *domain.TokenResponse
	err = u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		if u.d.IdemRepo != nil {
			existingIdem, acquired, err := u.d.IdemRepo.Acquire(txCtx, idemScope, idemKey, reqHash, registrationReplayTTL)
			if err != nil {
				return err
			}
			if !acquired {
				if in.IdempotencyKey == "" {
					return errs.ErrUnauthorized
				}
				replayResp, err = readRegistrationReplay(existingIdem, reqHash, tempDEK)
				return err
			}
		}

		// Re-check uniqueness inside transaction to stop concurrent registration race (SEC-02).
		dup, err := u.d.UserRepo.GetByEmailBlindIdx(txCtx, emailBlind)
		if err != nil {
			return err
		}
		if dup != nil {
			return fmt.Errorf("%w: account already verified", errs.ErrConflict)
		}
		if phoneBlind != "" {
			dupPhone, err := u.d.UserRepo.GetByPhoneBlindIdx(txCtx, phoneBlind)
			if err != nil {
				return err
			}
			if dupPhone != nil {
				return fmt.Errorf("%w: phone already registered", errs.ErrConflict)
			}
		}

		if err := u.d.CredRepo.MarkPendingRegistrationVerified(txCtx, reg.ID); err != nil {
			return err
		}
		if err := u.d.UserRepo.Store(txCtx, user); err != nil {
			return err
		}
		if err := u.d.TenantRepo.CreateMembership(txCtx, &domain.TenantMembership{
			ID:         membershipID,
			TenantID:   tenant.ID,
			UserID:     userID,
			Status:     "active",
			Department: "External",
		}); err != nil {
			return err
		}
		if u.d.AuthZRepo != nil {
			// Assign system role customer_default (seeded ID 0193a802-0000-7000-8000-000000000001)
			if err := u.d.AuthZRepo.AssignRole(txCtx, membershipID, "0193a802-0000-7000-8000-000000000001", "direct", userID, nil); err != nil {
				return err
			}
		}
		if err := u.d.CredRepo.RecordConsents(txCtx, []domain.UserConsent{
			{UserID: userID, PolicyType: "tos", PolicyVersion: payload.TOSVersion, IPAddress: nonEmpty(in.IPAddress, payload.IPAddress), AcceptedAt: now},
			{UserID: userID, PolicyType: "privacy", PolicyVersion: payload.TOSVersion, IPAddress: nonEmpty(in.IPAddress, payload.IPAddress), AcceptedAt: now},
		}); err != nil {
			return err
		}
		if err := u.d.SessionRepo.CreateWithTokenIndex(txCtx, sess, accessHash, refreshHash, now.Add(accessTTL), now.Add(refreshIdleTTL)); err != nil {
			return err
		}
		if u.d.OutboxRepo != nil {
			walletPayload, _ := json.Marshal(map[string]any{
				"user_id":   userID,
				"tenant_id": tenant.ID,
				"kyc_tier":  "Pending",
				"currency":  "IDR",
			})
			if err := u.d.OutboxRepo.Enqueue(txCtx, &domain.OutboxEvent{
				TenantID:       tenant.ID,
				AggregateID:    userID,
				AggregateSeq:   1,
				EventType:      "wallet.provision",
				IdempotencyKey: fmt.Sprintf("wallet:%s:%s", tenant.ID, userID),
				PayloadJSON:    string(walletPayload),
				CreatedAt:      now,
			}); err != nil {
				return err
			}
		}
		if u.d.IdemRepo != nil && in.IdempotencyKey != "" {
			respJSON, err := json.Marshal(domain.TokenResponse{
				AccessToken:  rawAccess,
				RefreshToken: rawRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    int(accessTTL.Seconds()),
				SessionID:    sessionID,
				User:         user,
			})
			if err != nil {
				return err
			}
			sealed, err := security.EncryptPII(tempDEK, string(respJSON))
			if err != nil {
				return err
			}
			body, err := json.Marshal(sealed)
			if err != nil {
				return err
			}
			return u.d.IdemRepo.Complete(txCtx, idemScope, idemKey, 200, string(body))
		}
		if u.d.IdemRepo != nil {
			return u.d.IdemRepo.Complete(txCtx, idemScope, idemKey, 200, "null")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if replayResp != nil {
		return u.checkRegistrationReplay(ctx, replayResp)
	}

	if u.d.SessionStore != nil {
		scopes, authVer, sErr := resolveScopesAuthoritative(ctx, u.d.AuthZEvaluator, tenant.ID, userID)
		if sErr != nil {
			return nil, fmt.Errorf("%w: authorization verification failed", errs.ErrServiceUnavailable)
		}
		if authVer <= 0 {
			return nil, errs.ErrForbidden
		}
		rsvID := newUUIDv7String()
		_, _ = u.d.SessionStore.ReserveDeviceSlot(ctx, userID, in.DeviceID, rsvID, now, 30, 4)
		_ = u.d.SessionStore.CommitDeviceSlot(ctx, userID, in.DeviceID, rsvID, sessionID, now, now, refreshAbsTTL)
		rec := buildSessionCacheRecord(sess, user, scopes, authVer, now.Add(accessTTL))
		if err := u.d.SessionStore.SaveAccessSession(ctx, accessHash, rec, accessTTL); err != nil {
			return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
		}
		if err := u.d.SessionStore.SaveRefreshSession(ctx, refreshHash, rec, refreshIdleTTL); err != nil {
			return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
		}
	}

	return &domain.TokenResponse{
		AccessToken:  rawAccess,
		RefreshToken: rawRefresh,
		TokenType:    "Bearer",
		ExpiresIn:    int(accessTTL.Seconds()),
		SessionID:    sessionID,
		User:         user,
	}, nil
}

func readRegistrationReplay(rec *domain.IdempotencyRecord, reqHash string, key []byte) (*domain.TokenResponse, error) {
	if rec == nil || !time.Now().Before(rec.LockedUntil) {
		return nil, errs.ErrUnauthorized
	}
	if rec.RequestHash != reqHash {
		return nil, fmt.Errorf("%w: idempotency payload mismatch", errs.ErrUnprocessableEntity)
	}
	if rec.Status != "COMPLETED" {
		return nil, errs.ErrConflict
	}
	var sealed string
	if err := json.Unmarshal([]byte(rec.ResponseBody), &sealed); err != nil || sealed == "" {
		return nil, errs.ErrUnauthorized
	}
	response, err := security.DecryptPII(key, sealed)
	if err != nil {
		return nil, err
	}
	var tokens domain.TokenResponse
	if err := json.Unmarshal([]byte(response), &tokens); err != nil {
		return nil, err
	}
	return &tokens, nil
}

func (u *authV1Usecase) checkRegistrationReplay(ctx context.Context, tokens *domain.TokenResponse) (*domain.TokenResponse, error) {
	if u.d.SessionStore != nil {
		session, err := u.d.SessionStore.GetAccessSession(ctx, u.d.OpaqueMgr.HashToken(tokens.AccessToken))
		if err != nil {
			return nil, errs.ErrServiceUnavailable
		}
		if session == nil || session.SessionID != tokens.SessionID {
			return nil, errs.ErrUnauthorized
		}
	}
	return tokens, nil
}

func (u *authV1Usecase) Login(ctx context.Context, in domain.LoginV1Input) (*domain.TokenResponse, error) {
	if strings.TrimSpace(in.Identifier) == "" || in.Password == "" || strings.TrimSpace(in.DeviceID) == "" {
		return nil, fmt.Errorf("%w: identifier, password, and device_id are required", errs.ErrValidation)
	}
	if u.d.SessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}

	tenant, err := u.resolveTenant(ctx, in.TenantSlug)
	if err != nil {
		return nil, err
	}

	ident := strings.ToLower(strings.TrimSpace(in.Identifier))
	blind := security.BlindIndex(u.d.BlindIndexKey, ident)
	user, err := u.d.UserRepo.GetByEmailBlindIdx(ctx, blind)
	if err != nil {
		return nil, err
	}
	if user == nil {
		user, err = u.d.UserRepo.GetByPhoneBlindIdx(ctx, blind)
		if err != nil {
			return nil, err
		}
	}
	if user == nil {
		return nil, errs.ErrUnauthorized
	}
	if user.Status != "Active" {
		return nil, errs.ErrAccountLocked
	}
	now := time.Now().UTC()
	if user.LockedUntil != nil && user.LockedUntil.After(now) {
		return nil, errs.ErrAccountLocked
	}
	if user.PasswordHash == "" || user.UserType == "workforce" {
		// Workforce accounts authenticate via Enterprise OIDC/SAML (ADR-001).
		return nil, fmt.Errorf("%w: password login disabled for workforce identity", errs.ErrForbidden)
	}

	matched, err := u.d.Hasher.Verify(ctx, in.Password, user.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !matched {
		attempts := user.FailedAttempts + 1
		var lockUntil *time.Time
		maxFail := u.d.SecCfg.MaxLoginFailures
		if maxFail <= 0 {
			maxFail = 5
		}
		if attempts >= maxFail {
			t := now.Add(nonZeroDuration(u.d.SecCfg.LockoutDuration, 15*time.Minute))
			lockUntil = &t
		}
		_ = u.d.UserRepo.UpdateFailedAttempts(ctx, user.ID, attempts, lockUntil)
		return nil, errs.ErrUnauthorized
	}

	if user.FailedAttempts > 0 || user.LockedUntil != nil {
		_ = u.d.UserRepo.UpdateFailedAttempts(ctx, user.ID, 0, nil)
	}
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(now) {
		known, err := u.d.SessionRepo.HasRecentDevice(ctx, user.ID, in.DeviceID, now.Add(-nonZeroDuration(u.d.SecCfg.RefreshAbsoluteTTL, 30*24*time.Hour)))
		if err != nil {
			return nil, err
		}
		if !known {
			return nil, errs.ErrCoolingOffActive
		}
	}

	var mfaVerifiedAt *time.Time
	if user.MFAEnabled {
		if strings.TrimSpace(in.RecoveryCode) != "" {
			extRepo, ok := u.d.CredRepo.(domain.MFAExtendedRepository)
			if !ok {
				return nil, errs.ErrUnauthorized
			}
			rcHash := u.d.OpaqueMgr.HashToken(canonicalRecoveryInput(user.ID, in.RecoveryCode))
			consumed, err := extRepo.ConsumeRecoveryCode(ctx, user.ID, rcHash)
			if err != nil {
				return nil, err
			}
			if !consumed {
				return nil, errs.ErrUnauthorized
			}
			mfaVerifiedAt = &now
		} else {
			if strings.TrimSpace(in.TOTPCode) == "" {
				return nil, errs.ErrStepUpMFARequired
			}
			mfaMethod, err := u.d.CredRepo.GetTOTPMethod(ctx, user.ID)
			if err != nil || mfaMethod == nil || !mfaMethod.IsVerified {
				return nil, errs.ErrUnauthorized
			}
			dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
			if err != nil {
				return nil, err
			}
			secret, err := security.DecryptPII(dek, mfaMethod.SecretEnc)
			if err != nil {
				return nil, err
			}
			step, ok := security.VerifyTOTPCode(secret, in.TOTPCode, now, mfaMethod.LastTOTPStep)
			if !ok {
				return nil, errs.ErrUnauthorized
			}
			if err := u.d.CredRepo.UpdateTOTPStepAndVerify(ctx, mfaMethod.ID, step); err != nil {
				return nil, err
			}
			mfaVerifiedAt = &now
		}
	}

	// Verify active tenant/membership and resolve authoritative scopes BEFORE reserving slots or issuing tokens.
	scopes, authVer, err := resolveScopesAuthoritative(ctx, u.d.AuthZEvaluator, tenant.ID, user.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: authorization verification failed", errs.ErrServiceUnavailable)
	}
	if authVer <= 0 {
		return nil, errs.ErrForbidden
	}

	// Atomic 4-device reservation via Redis Lua (ADR-003).
	rsvID := newUUIDv7String()
	rsv, err := u.d.SessionStore.ReserveDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, now, 30, 4)
	if err != nil {
		return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
	}

	if rsv.Status == "ERR_FULL" {
		// During 24h cooling-off, limited revoke token must NOT allow revoking devices (SEC-10).
		if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(now) {
			return nil, &errs.AppError{
				StatusCode: 403,
				Code:       errs.CodeCoolingOffActive,
				Message:    "maximum devices reached while account is in 24h cooling-off period",
				Data:       map[string]any{"max_devices": 4, "active_devices": rsv.ActiveDevices},
				Err:        errs.ErrCoolingOffActive,
			}
		}

		limRaw, limHash, err := u.d.OpaqueMgr.GenerateLimitedRevokeToken()
		if err != nil {
			return nil, err
		}
		limTTL := nonZeroDuration(u.d.SecCfg.LimitedRevokeTTL, 3*time.Minute)
		if err := u.d.SessionStore.SaveAccessSession(ctx, limHash, domain.SessionCacheRecord{
			SessionID:       "lim-" + newUUIDv7String(),
			UserID:          user.ID,
			TenantID:        tenant.ID,
			ActorType:       user.UserType,
			DeviceID:        in.DeviceID,
			CoolingOffUntil: user.CoolingOffUntil,
			Scopes:          []string{"sessions:list", "sessions:revoke_for_login"},
			IsLimitedRevoke: true,
			ExpiresAt:       now.Add(limTTL),
		}, limTTL); err != nil {
			return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
		}

		return nil, &errs.AppError{
			StatusCode: 409,
			Code:       errs.CodeMaxDevicesReached,
			Message:    "Maximum 4 active devices reached. Revoke one active device to continue.",
			Data: map[string]any{
				"max_devices":              4,
				"limited_action_token":     limRaw,
				"token_expires_in_seconds": int(limTTL.Seconds()),
				"allowed_scopes":           []string{"sessions:list", "sessions:revoke_for_login"},
				"active_devices":           rsv.ActiveDevices,
			},
			Err: errs.ErrMaxDevicesReached,
		}
	}

	rawAccess, accessHash, err := u.d.OpaqueMgr.GenerateAccessToken()
	if err != nil {
		_ = u.d.SessionStore.RollbackDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, rsv.OldSessionRef)
		return nil, err
	}
	rawRefresh, refreshHash, err := u.d.OpaqueMgr.GenerateRefreshToken()
	if err != nil {
		_ = u.d.SessionStore.RollbackDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, rsv.OldSessionRef)
		return nil, err
	}

	accessTTL := nonZeroDuration(u.d.SecCfg.AccessTokenTTL, 15*time.Minute)
	refreshIdleTTL := nonZeroDuration(u.d.SecCfg.RefreshIdleTTL, 7*24*time.Hour)
	refreshAbsTTL := nonZeroDuration(u.d.SecCfg.RefreshAbsoluteTTL, 30*24*time.Hour)

	sessionID := newUUIDv7String()
	familyID := newUUIDv7String()
	sess := &domain.Session{
		ID:               sessionID,
		CreatedAt:        now,
		TenantID:         tenant.ID,
		UserID:           user.ID,
		ActorType:        user.UserType,
		FamilyID:         familyID,
		DeviceID:         in.DeviceID,
		Device:           nonEmpty(in.DeviceName, "Client Device"),
		DeviceType:       normalizeDeviceType(in.DeviceType),
		IPAddress:        nonEmpty(in.IPAddress, "127.0.0.1"),
		AccessTokenHash:  accessHash,
		RefreshTokenHash: refreshHash,
		MFAVerifiedAt:    mfaVerifiedAt,
		IdleExpiresAt:    now.Add(refreshIdleTTL),
		LastActiveAt:     now,
		ExpiresAt:        now.Add(refreshAbsTTL),
	}

	if rsv.Status == "OK_REPLACE" && rsv.OldSessionRef != "" {
		oldParts := strings.Split(rsv.OldSessionRef, "|")
		if len(oldParts) >= 1 && oldParts[0] != "" {
			if oldSess, _ := u.d.SessionRepo.GetByID(ctx, oldParts[0]); oldSess != nil {
				_ = u.d.SessionStore.RevokeFamily(ctx, oldSess.FamilyID)
				_ = u.d.SessionRepo.RevokePartitioned(ctx, oldSess.ID, oldSess.CreatedAt)
			}
		}
	}

	if err := u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		return u.d.SessionRepo.CreateWithTokenIndex(txCtx, sess, accessHash, refreshHash, now.Add(accessTTL), now.Add(refreshIdleTTL))
	}); err != nil {
		_ = u.d.SessionStore.RollbackDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, rsv.OldSessionRef)
		return nil, err
	}

	if err := u.d.SessionStore.CommitDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, sessionID, now, now, refreshAbsTTL); err != nil {
		return nil, err
	}

	rec := buildSessionCacheRecord(sess, user, scopes, authVer, now.Add(accessTTL))
	if err := u.d.SessionStore.SaveAccessSession(ctx, accessHash, rec, accessTTL); err != nil {
		_ = u.d.SessionStore.RollbackDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, rsv.OldSessionRef)
		_ = u.d.SessionRepo.RevokePartitioned(ctx, sess.ID, sess.CreatedAt)
		return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
	}
	if err := u.d.SessionStore.SaveRefreshSession(ctx, refreshHash, rec, refreshIdleTTL); err != nil {
		_ = u.d.SessionStore.RollbackDeviceSlot(ctx, user.ID, in.DeviceID, rsvID, rsv.OldSessionRef)
		_ = u.d.SessionRepo.RevokePartitioned(ctx, sess.ID, sess.CreatedAt)
		return nil, fmt.Errorf("%w: session store unavailable", errs.ErrServiceUnavailable)
	}

	u.hydrateDecryptedPII(ctx, user)
	return &domain.TokenResponse{
		AccessToken:  rawAccess,
		RefreshToken: rawRefresh,
		TokenType:    "Bearer",
		ExpiresIn:    int(accessTTL.Seconds()),
		SessionID:    sessionID,
		User:         user,
	}, nil
}

func (u *authV1Usecase) Refresh(ctx context.Context, in domain.RefreshV1Input) (*domain.TokenResponse, error) {
	if strings.TrimSpace(in.RefreshToken) == "" || strings.TrimSpace(in.DeviceID) == "" {
		return nil, fmt.Errorf("%w: refresh_token and X-Device-Id are required", errs.ErrValidation)
	}
	if u.d.SessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}

	rawAccess, newAccessHash, err := u.d.OpaqueMgr.GenerateAccessToken()
	if err != nil {
		return nil, err
	}
	rawRefresh, newRefreshHash, err := u.d.OpaqueMgr.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	accessTTL := nonZeroDuration(u.d.SecCfg.AccessTokenTTL, 15*time.Minute)
	refreshIdleTTL := nonZeroDuration(u.d.SecCfg.RefreshIdleTTL, 7*24*time.Hour)
	graceWindow := nonZeroDuration(u.d.SecCfg.RTRGraceWindow, 10*time.Second)

	candidates := u.d.OpaqueMgr.CandidateHashes(in.RefreshToken)
	for _, oldRefreshHash := range candidates {
		sid, createdAt, kind, _, found, err := u.d.SessionRepo.LookupTokenIndex(ctx, oldRefreshHash)
		if err != nil {
			return nil, err
		}
		if !found || kind != "refresh" {
			continue
		}
		sess, err := u.d.SessionRepo.GetByIDPartitioned(ctx, sid, createdAt)
		if err != nil {
			return nil, err
		}
		if sess == nil || sess.ExpiresAt.Before(time.Now().UTC()) {
			return nil, errs.ErrUnauthorized
		}

		user, err := u.d.UserRepo.GetByID(ctx, sess.UserID)
		if err != nil || user == nil || user.Status != "Active" {
			return nil, errs.ErrUnauthorized
		}

		scopes, authVer, sErr := resolveScopesAuthoritative(ctx, u.d.AuthZEvaluator, sess.TenantID, sess.UserID)
		if sErr != nil {
			return nil, fmt.Errorf("%w: authorization verification failed", errs.ErrServiceUnavailable)
		}
		if authVer <= 0 {
			return nil, errs.ErrUnauthorized
		}

		now := time.Now().UTC()
		newRec := buildSessionCacheRecord(sess, user, scopes, authVer, now.Add(accessTTL))
		graceOut := domain.RTRGracePayload{
			AccessToken:  rawAccess,
			RefreshToken: rawRefresh,
			ExpiresIn:    int(accessTTL.Seconds()),
			SessionID:    sess.ID,
			UserID:       sess.UserID,
			TenantID:     sess.TenantID,
		}

		rotRes, err := u.d.SessionStore.RotateRefreshWithGrace(
			ctx, oldRefreshHash, newAccessHash, newRefreshHash, in.DeviceID, in.AttestationHash,
			newRec, newRec, graceOut, graceWindow, accessTTL, refreshIdleTTL,
		)
		if err != nil {
			return nil, err
		}

		switch rotRes.Status {
		case "GRACE_HIT":
			if rotRes.GraceOutput == nil {
				return nil, errs.ErrUnauthorized
			}
			return &domain.TokenResponse{
				AccessToken:  rotRes.GraceOutput.AccessToken,
				RefreshToken: rotRes.GraceOutput.RefreshToken,
				TokenType:    "Bearer",
				ExpiresIn:    rotRes.GraceOutput.ExpiresIn,
				SessionID:    rotRes.GraceOutput.SessionID,
			}, nil
		case "ERR_REUSE_DETECTED":
			_ = u.d.SessionRepo.RevokeFamily(ctx, sess.FamilyID)
			_ = u.d.SessionStore.RemoveDeviceSlot(ctx, sess.UserID, sess.DeviceID)
			return nil, errs.ErrTokenReuseDetected
		case "ERR_NOT_FOUND":
			return nil, errs.ErrUnauthorized
		case "ROTATED":
			if err := u.d.SessionRepo.RotateSessionTokens(
				ctx, sess.ID, sess.CreatedAt, oldRefreshHash, newAccessHash, newRefreshHash,
				now.Add(accessTTL), now.Add(refreshIdleTTL),
			); err != nil {
				return nil, err
			}
			return &domain.TokenResponse{
				AccessToken:  rawAccess,
				RefreshToken: rawRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    int(accessTTL.Seconds()),
				SessionID:    sess.ID,
			}, nil
		}
	}

	return nil, errs.ErrUnauthorized
}

func (u *authV1Usecase) Logout(ctx context.Context, rawAccessToken string) error {
	if u.d.SessionStore == nil {
		return errs.ErrServiceUnavailable
	}
	for _, h := range u.d.OpaqueMgr.CandidateHashes(rawAccessToken) {
		rec, err := u.d.SessionStore.GetAccessSession(ctx, h)
		if err != nil {
			return err
		}
		if rec != nil {
			_ = u.d.SessionStore.DeleteAccessSession(ctx, h)
			if rec.FamilyID != "" {
				_ = u.d.SessionStore.RevokeFamily(ctx, rec.FamilyID)
			}
			if rec.DeviceID != "" {
				_ = u.d.SessionStore.RemoveDeviceSlot(ctx, rec.UserID, rec.DeviceID)
			}
			if rec.SessionID != "" && !rec.SessionCreatedAt.IsZero() {
				_ = u.d.SessionRepo.RevokePartitioned(ctx, rec.SessionID, rec.SessionCreatedAt)
			}
			return nil
		}
	}
	return nil
}

func (u *authV1Usecase) Me(ctx context.Context, userID, _ string) (*domain.IAMUser, error) {
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	u.hydrateDecryptedPII(ctx, user)
	return user, nil
}

func (u *authV1Usecase) ListActiveSessions(ctx context.Context, userID, currentSessionID string) ([]domain.Session, error) {
	sessions, err := u.d.SessionRepo.ListByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	for i := range sessions {
		sessions[i].IsCurrent = sessions[i].ID == currentSessionID
	}
	return sessions, nil
}

func (u *authV1Usecase) RevokeSession(ctx context.Context, userID, targetSessionID string, isLimitedToken bool, coolingOffUntil *time.Time) error {
	now := time.Now().UTC()
	if isLimitedToken {
		if coolingOffUntil != nil && coolingOffUntil.After(now) {
			return errs.ErrCoolingOffActive
		}
		maxDaily := u.d.SecCfg.LimitedRevokeDailyMax
		if maxDaily <= 0 {
			maxDaily = 3
		}
		cnt, err := u.d.SessionStore.IncrementLimitedRevokeCount(ctx, userID, 24*time.Hour)
		if err != nil {
			return errs.ErrServiceUnavailable
		}
		if int(cnt) > maxDaily {
			return errs.ErrRateLimited
		}
	}

	target, err := u.d.SessionRepo.GetByID(ctx, targetSessionID)
	if err != nil {
		return err
	}
	if target == nil {
		return errs.ErrNotFound
	}
	if target.UserID != userID {
		return errs.ErrForbidden
	}

	if err := u.d.SessionRepo.RevokePartitioned(ctx, target.ID, target.CreatedAt); err != nil {
		return err
	}
	if u.d.SessionStore != nil {
		_ = u.d.SessionStore.RevokeFamily(ctx, target.FamilyID)
		_ = u.d.SessionStore.RemoveDeviceSlot(ctx, userID, target.DeviceID)
	}
	return nil
}

func (u *authV1Usecase) ForgotPassword(ctx context.Context, _ string, email, _ string) error {
	norm := strings.ToLower(strings.TrimSpace(email))
	if !isEmailContact(norm) {
		return fmt.Errorf("%w: a valid email address is required", errs.ErrValidation)
	}
	blind := security.BlindIndex(u.d.BlindIndexKey, norm)
	allowed, err := u.allowOTPSend(ctx, "password_reset_otp", blind)
	if err != nil || !allowed {
		return err
	}
	user, err := u.d.UserRepo.GetByEmailBlindIdx(ctx, blind)
	if err != nil {
		return err
	}
	if user == nil || user.UserType == "workforce" {
		return nil // Anti-enumeration 202 Accepted (SEC-01)
	}
	otp, err := generateSixDigitOTP()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := u.d.CredRepo.CreateCredentialVerification(ctx, &domain.CredentialVerification{
		ID:        newUUIDv7String(),
		UserID:    user.ID,
		Purpose:   "password_reset",
		OTPHash:   u.d.OpaqueMgr.HashToken("pwdreset:" + user.ID + ":" + otp),
		ExpiresAt: now.Add(15 * time.Minute),
		CreatedAt: now,
	}); err != nil {
		return err
	}
	return u.d.OTPSender.SendOTP(ctx, "email", norm, otp, "password_reset")
}

func (u *authV1Usecase) ResetPassword(ctx context.Context, email, otpCode, newPassword, totpCode string) error {
	if err := security.ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}
	norm := strings.ToLower(strings.TrimSpace(email))
	user, err := u.d.UserRepo.GetByEmailBlindIdx(ctx, security.BlindIndex(u.d.BlindIndexKey, norm))
	if err != nil {
		return err
	}
	if user == nil || user.UserType == "workforce" {
		return errs.ErrUnauthorized
	}

	verif, err := u.d.CredRepo.GetLatestCredentialVerification(ctx, user.ID, "password_reset")
	if err != nil || verif == nil || verif.ConsumedAt != nil || verif.ExpiresAt.Before(time.Now().UTC()) {
		return errs.ErrUnauthorized
	}
	if err := u.d.CredRepo.ReserveCredentialOTPAttempt(ctx, verif.ID, maxOTPAttempts); err != nil {
		return err
	}
	expected := u.d.OpaqueMgr.HashToken("pwdreset:" + user.ID + ":" + strings.TrimSpace(otpCode))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(verif.OTPHash)) != 1 {
		return errs.ErrUnauthorized
	}

	if user.MFAEnabled {
		if err := u.verifyUserTOTP(ctx, user, totpCode); err != nil {
			return err
		}
	}

	if err := u.checkPasswordReuse(ctx, user.ID, newPassword); err != nil {
		return err
	}
	newHash, err := u.d.Hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	coolUntil := time.Now().UTC().Add(nonZeroDuration(u.d.SecCfg.CoolingOffDuration, 24*time.Hour))

	return u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		if err := u.d.CredRepo.ConsumeCredentialVerification(txCtx, verif.ID); err != nil {
			return err
		}
		if err := u.d.UserRepo.UpdatePassword(txCtx, user.ID, newHash, &coolUntil); err != nil {
			return err
		}
		if err := u.d.CredRepo.AddPasswordHistory(txCtx, user.ID, newHash); err != nil {
			return err
		}
		sessions, err := u.d.SessionRepo.ListByUserID(txCtx, user.ID)
		if err != nil {
			return err
		}
		if err := u.d.SessionRepo.RevokeAllByUserID(txCtx, user.ID); err != nil {
			return err
		}
		return u.revokeCachedSessions(txCtx, sessions, "")
	})
}

func (u *authV1Usecase) ChangePassword(ctx context.Context, userID, currentSessionID, currentPassword, newPassword, totpCode string) error {
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return errs.ErrNotFound
	}
	now := time.Now().UTC()
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(now) {
		return errs.ErrCoolingOffActive
	}
	ok, err := u.d.Hasher.Verify(ctx, currentPassword, user.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
		return errs.ErrUnauthorized
	}
	if user.MFAEnabled {
		if err := u.verifyUserTOTP(ctx, user, totpCode); err != nil {
			return err
		}
	}
	if err := security.ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}
	if err := u.checkPasswordReuse(ctx, user.ID, newPassword); err != nil {
		return err
	}
	newHash, err := u.d.Hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}

	return u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		if err := u.d.UserRepo.UpdatePassword(txCtx, user.ID, newHash, nil); err != nil {
			return err
		}
		if err := u.d.CredRepo.AddPasswordHistory(txCtx, user.ID, newHash); err != nil {
			return err
		}
		sessions, err := u.d.SessionRepo.ListByUserID(txCtx, user.ID)
		if err != nil {
			return err
		}
		if err := u.d.SessionRepo.RevokeOtherUserSessions(txCtx, user.ID, currentSessionID); err != nil {
			return err
		}
		return u.revokeCachedSessions(txCtx, sessions, currentSessionID)
	})
}

func (u *authV1Usecase) EnrollTOTP(ctx context.Context, userID, accountLabel string) (string, string, error) {
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return "", "", errs.ErrNotFound
	}
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(time.Now().UTC()) {
		return "", "", errs.ErrCoolingOffActive
	}
	if user.MFAEnabled {
		return "", "", fmt.Errorf("%w: TOTP is already enrolled", errs.ErrConflict)
	}
	if accountLabel == "" {
		u.hydrateDecryptedPII(ctx, user)
		accountLabel = nonEmpty(user.Email, user.Username)
	}
	secret, uri, err := security.GenerateTOTPSecret("FolksArt", accountLabel)
	if err != nil {
		return "", "", err
	}
	dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return "", "", err
	}
	secretEnc, err := security.EncryptPII(dek, secret)
	if err != nil {
		return "", "", err
	}
	if err := u.d.CredRepo.UpsertTOTPMethod(ctx, &domain.UserMFAMethod{
		ID:         newUUIDv7String(),
		UserID:     user.ID,
		MethodType: "totp",
		SecretEnc:  secretEnc,
		IsVerified: false,
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		return "", "", err
	}
	return secret, uri, nil
}

func (u *authV1Usecase) VerifyTOTP(ctx context.Context, userID, sessionID string, _ time.Time, code string) error {
	if sessionID == "" {
		return errs.ErrUnauthorized
	}
	if u.d.SessionStore == nil {
		return errs.ErrServiceUnavailable
	}
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return errs.ErrNotFound
	}
	m, err := u.d.CredRepo.GetTOTPMethod(ctx, userID)
	if err != nil || m == nil {
		return errs.ErrNotFound
	}
	dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return err
	}
	secret, err := security.DecryptPII(dek, m.SecretEnc)
	if err != nil {
		return err
	}
	verifiedAt := time.Now().UTC()
	step, ok := security.VerifyTOTPCode(secret, code, verifiedAt, m.LastTOTPStep)
	if !ok {
		return errs.ErrUnauthorized
	}
	err = u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		if err := u.d.CredRepo.UpdateTOTPStepAndVerify(txCtx, m.ID, step); err != nil {
			return err
		}
		if user.MFAEnabled {
			return nil
		}
		return u.d.UserRepo.SetMFAEnabled(txCtx, user.ID, true)
	})
	if err != nil {
		return err
	}
	if err := u.d.SessionStore.MarkSessionMFA(ctx, sessionID, verifiedAt); err != nil {
		return fmt.Errorf("%w: record session MFA verification", errs.ErrServiceUnavailable)
	}
	return nil
}

func (u *authV1Usecase) RequestContactChange(ctx context.Context, userID, channel, newValue, currentPassword, totpCode string) error {
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return errs.ErrNotFound
	}
	ok, err := u.d.Hasher.Verify(ctx, currentPassword, user.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
		return errs.ErrUnauthorized
	}
	if user.MFAEnabled {
		if err := u.verifyUserTOTP(ctx, user, totpCode); err != nil {
			return err
		}
	}

	channel = strings.ToLower(strings.TrimSpace(channel))
	norm := strings.ToLower(strings.TrimSpace(newValue))
	purpose := "contact_change_email"
	switch channel {
	case "phone":
		if !e164Contact.MatchString(norm) {
			return fmt.Errorf("%w: use E.164 phone format", errs.ErrValidation)
		}
		purpose = "contact_change_phone"
	case "email":
		if !isEmailContact(norm) {
			return fmt.Errorf("%w: a valid email address is required", errs.ErrValidation)
		}
	default:
		return fmt.Errorf("%w: channel must be email or phone", errs.ErrValidation)
	}
	dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return err
	}
	targetEnc, err := security.EncryptPII(dek, norm)
	if err != nil {
		return err
	}
	otp, err := generateSixDigitOTP()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := u.d.CredRepo.CreateCredentialVerification(ctx, &domain.CredentialVerification{
		ID:               newUUIDv7String(),
		UserID:           user.ID,
		Purpose:          purpose,
		TargetContactEnc: targetEnc,
		TargetBlindIdx:   security.BlindIndex(u.d.BlindIndexKey, norm),
		OTPHash:          u.d.OpaqueMgr.HashToken(purpose + ":" + user.ID + ":" + otp),
		ExpiresAt:        now.Add(5 * time.Minute),
		CreatedAt:        now,
	}); err != nil {
		return err
	}

	return u.d.OTPSender.SendOTP(ctx, channel, norm, otp, purpose)
}

func (u *authV1Usecase) VerifyContactChange(ctx context.Context, userID, channel, otpCode string) error {
	user, err := u.d.UserRepo.GetByID(ctx, userID)
	if err != nil || user == nil {
		return errs.ErrNotFound
	}
	channel = strings.ToLower(strings.TrimSpace(channel))
	purpose := "contact_change_email"
	if channel == "phone" {
		purpose = "contact_change_phone"
	} else if channel != "email" {
		return fmt.Errorf("%w: channel must be email or phone", errs.ErrValidation)
	}
	verif, err := u.d.CredRepo.GetLatestCredentialVerification(ctx, userID, purpose)
	if err != nil || verif == nil || verif.ConsumedAt != nil || verif.ExpiresAt.Before(time.Now().UTC()) {
		return errs.ErrUnauthorized
	}
	if err := u.d.CredRepo.ReserveCredentialOTPAttempt(ctx, verif.ID, maxOTPAttempts); err != nil {
		return err
	}
	expected := u.d.OpaqueMgr.HashToken(purpose + ":" + userID + ":" + strings.TrimSpace(otpCode))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(verif.OTPHash)) != 1 {
		return errs.ErrUnauthorized
	}

	coolUntil := time.Now().UTC().Add(nonZeroDuration(u.d.SecCfg.CoolingOffDuration, 24*time.Hour))
	return u.d.UoW.Execute(ctx, func(txCtx context.Context) error {
		if err := u.d.CredRepo.ConsumeCredentialVerification(txCtx, verif.ID); err != nil {
			return err
		}
		if err := u.d.UserRepo.UpdateContact(txCtx, userID, channel, verif.TargetContactEnc, verif.TargetBlindIdx, coolUntil); err != nil {
			return err
		}
		if u.d.OutboxRepo != nil {
			// The destination is the previously verified contact. For first-time phone
			// binding, alert the existing verified email instead.
			alert := domain.ContactChangeAlert{Channel: "email", DestinationEnc: user.EmailEnc}
			if channel == "phone" && user.PhoneEnc != "" {
				alert = domain.ContactChangeAlert{Channel: "phone", DestinationEnc: user.PhoneEnc}
			}
			alertPayload, err := json.Marshal(alert)
			if err != nil {
				return err
			}
			return u.d.OutboxRepo.Enqueue(txCtx, &domain.OutboxEvent{
				TenantID:       user.DefaultTenantID,
				AggregateID:    userID,
				EventType:      domain.ContactChangeAlertEvent,
				IdempotencyKey: fmt.Sprintf("alert:contact:%s:%s", userID, verif.ID),
				PayloadJSON:    string(alertPayload),
			})
		}
		return nil
	})
}

func (u *authV1Usecase) verifyUserTOTP(ctx context.Context, user *domain.IAMUser, code string) error {
	if strings.TrimSpace(code) == "" {
		return errs.ErrStepUpMFARequired
	}
	m, err := u.d.CredRepo.GetTOTPMethod(ctx, user.ID)
	if err != nil || m == nil || !m.IsVerified {
		return errs.ErrUnauthorized
	}
	dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return err
	}
	secret, err := security.DecryptPII(dek, m.SecretEnc)
	if err != nil {
		return err
	}
	step, ok := security.VerifyTOTPCode(secret, code, time.Now().UTC(), m.LastTOTPStep)
	if !ok {
		return errs.ErrUnauthorized
	}
	return u.d.CredRepo.UpdateTOTPStepAndVerify(ctx, m.ID, step)
}

func (u *authV1Usecase) checkPasswordReuse(ctx context.Context, userID, newPassword string) error {
	hashes, err := u.d.CredRepo.ListRecentPasswordHashes(ctx, userID, 5)
	if err != nil {
		return err
	}
	for _, oldHash := range hashes {
		if match, _ := u.d.Hasher.Verify(ctx, newPassword, oldHash); match {
			return fmt.Errorf("%w: cannot reuse any of your last 5 passwords", errs.ErrValidation)
		}
	}
	return nil
}

func (u *authV1Usecase) revokeCachedSessions(ctx context.Context, sessions []domain.Session, keepSessionID string) error {
	if u.d.SessionStore == nil {
		return nil
	}
	var err error
	for _, s := range sessions {
		if s.ID != keepSessionID {
			err = errors.Join(err, u.d.SessionStore.RevokeFamily(ctx, s.FamilyID), u.d.SessionStore.RemoveDeviceSlot(ctx, s.UserID, s.DeviceID))
		}
	}
	if err != nil {
		return fmt.Errorf("%w: session revocation not confirmed", errs.ErrServiceUnavailable)
	}
	return nil
}

func (u *authV1Usecase) hydrateDecryptedPII(ctx context.Context, user *domain.IAMUser) {
	if user == nil || user.UserDEKKMSRef == "" || user.UserDEKErasedAt != nil {
		return
	}
	dek, err := u.d.KMS.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return
	}
	if user.EmailEnc != "" {
		if dec, err := security.DecryptPII(dek, user.EmailEnc); err == nil {
			user.Email = dec
		}
	}
	if user.PhoneEnc != "" {
		if dec, err := security.DecryptPII(dek, user.PhoneEnc); err == nil {
			user.Phone = dec
		}
	}
}

func buildSessionCacheRecord(sess *domain.Session, user *domain.IAMUser, scopes []string, authVer int64, exp time.Time) domain.SessionCacheRecord {
	return domain.SessionCacheRecord{
		SessionID:        sess.ID,
		SessionCreatedAt: sess.CreatedAt,
		UserID:           user.ID,
		TenantID:         sess.TenantID,
		ActorType:        sess.ActorType,
		DeviceID:         sess.DeviceID,
		DeviceName:       sess.Device,
		DeviceType:       sess.DeviceType,
		FamilyID:         sess.FamilyID,
		MFAVerifiedAt:    sess.MFAVerifiedAt,
		CoolingOffUntil:  user.CoolingOffUntil,
		KYCStatus:        user.KYCStatus,
		RiskScore:        user.RiskScore,
		AuthVersion:      authVer,
		Scopes:           scopes,
		ExpiresAt:        exp,
	}
}

func buildUsername(name, id string) string {
	clean := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), " ", ""))
	if len(clean) > 12 {
		clean = clean[:12]
	}
	if clean == "" {
		clean = "usr"
	}
	suffix := id
	if len(suffix) > 8 {
		suffix = suffix[len(suffix)-8:]
	}
	return clean + "_" + suffix
}

func normalizeDeviceType(dt string) string {
	switch strings.ToLower(strings.TrimSpace(dt)) {
	case "android", "ios", "desktop":
		return strings.ToLower(strings.TrimSpace(dt))
	default:
		return "web"
	}
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func nonZeroDuration(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}
