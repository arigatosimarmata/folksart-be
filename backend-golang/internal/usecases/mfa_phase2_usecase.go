package usecases

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

const recoveryCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

type mfaPhase2Usecase struct {
	userRepo     domain.UserRepository
	credRepo     domain.CredentialRepository
	mfaExtRepo   domain.MFAExtendedRepository
	sessionStore domain.SessionStore
	opaqueMgr    *security.OpaqueTokenManager
	uow          domain.UnitOfWork
}

func NewMFAPhase2Usecase(
	userRepo domain.UserRepository,
	credRepo domain.CredentialRepository,
	sessionStore domain.SessionStore,
	opaqueMgr *security.OpaqueTokenManager,
	uow domain.UnitOfWork,
) domain.MFAPhase2Usecase {
	var ext domain.MFAExtendedRepository
	if r, ok := credRepo.(domain.MFAExtendedRepository); ok {
		ext = r
	}
	return &mfaPhase2Usecase{
		userRepo:     userRepo,
		credRepo:     credRepo,
		mfaExtRepo:   ext,
		sessionStore: sessionStore,
		opaqueMgr:    opaqueMgr,
		uow:          uow,
	}
}

func (u *mfaPhase2Usecase) ListMFAMethods(ctx context.Context, userID string) (*domain.MFAMethodsSummary, error) {
	if u.userRepo == nil || u.mfaExtRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}
	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	totpEnabled := false
	if u.credRepo != nil {
		if m, err := u.credRepo.GetTOTPMethod(ctx, userID); err == nil && m != nil && m.IsVerified {
			totpEnabled = true
		}
	}
	remaining, err := u.mfaExtRepo.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return nil, err
	}
	passkeys, err := u.mfaExtRepo.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &domain.MFAMethodsSummary{
		TOTPEnabled:            totpEnabled,
		RecoveryCodesRemaining: remaining,
		Passkeys:               passkeys,
	}, nil
}

func (u *mfaPhase2Usecase) GenerateRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	if u.userRepo == nil || u.mfaExtRepo == nil || u.opaqueMgr == nil {
		return nil, errs.ErrServiceUnavailable
	}
	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(time.Now().UTC()) {
		return nil, errs.ErrCoolingOffActive
	}
	codes := make([]string, 10)
	hashes := make([]string, 10)
	for i := range codes {
		code, err := generateRecoveryCode()
		if err != nil {
			return nil, err
		}
		codes[i] = code
		hashes[i] = u.opaqueMgr.HashToken(canonicalRecoveryInput(userID, code))
	}
	if err := runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if err := u.mfaExtRepo.ReplaceRecoveryCodes(txCtx, userID, hashes); err != nil {
			return err
		}
		if !user.MFAEnabled {
			return u.userRepo.SetMFAEnabled(txCtx, userID, true)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return codes, nil
}

func (u *mfaPhase2Usecase) BeginWebAuthnRegistration(ctx context.Context, userID, rpID, rpName string) (*domain.WebAuthnBeginResponse, error) {
	if u.userRepo == nil || u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	if user.CoolingOffUntil != nil && user.CoolingOffUntil.After(time.Now().UTC()) {
		return nil, errs.ErrCoolingOffActive
	}

	challengeID := newUUIDv7String()
	challenge := randomBase64URL(32)
	rpID = nonEmpty(rpID, "localhost")
	rpName = nonEmpty(rpName, "FolksArt IAM")
	payload, _ := json.Marshal(map[string]string{
		"user_id":   userID,
		"challenge": challenge,
		"kind":      "register",
		"rp_id":     rpID,
	})
	if err := u.sessionStore.SaveOIDCState(ctx, "webauthn:"+challengeID, string(payload), 5*time.Minute); err != nil {
		return nil, errs.ErrServiceUnavailable
	}
	return &domain.WebAuthnBeginResponse{
		ChallengeID: challengeID,
		Challenge:   challenge,
		RPID:        rpID,
		RPName:      rpName,
		UserID:      base64.RawURLEncoding.EncodeToString([]byte(userID)),
		UserName:    nonEmpty(user.Username, user.ID),
	}, nil
}

func (u *mfaPhase2Usecase) FinishWebAuthnRegistration(
	ctx context.Context,
	userID, challengeID, label, credentialID, clientDataJSONB64, publicKeySPKIB64, expectedOrigin string,
) (*domain.WebAuthnCredential, error) {
	if u.userRepo == nil || u.mfaExtRepo == nil || u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(challengeID) == "" || strings.TrimSpace(credentialID) == "" ||
		strings.TrimSpace(clientDataJSONB64) == "" || strings.TrimSpace(publicKeySPKIB64) == "" {
		return nil, fmt.Errorf("%w: challengeId, credentialId, clientDataJson, and publicKeySpki are required", errs.ErrValidation)
	}
	rawState, err := u.sessionStore.ConsumeOIDCState(ctx, "webauthn:"+strings.TrimSpace(challengeID))
	if err != nil {
		return nil, errs.ErrServiceUnavailable
	}
	if rawState == "" {
		return nil, errs.ErrUnauthorized
	}
	var st map[string]string
	if err := json.Unmarshal([]byte(rawState), &st); err != nil || st["user_id"] != userID || st["kind"] != "register" {
		return nil, errs.ErrUnauthorized
	}

	if err := validateWebAuthnClientData(clientDataJSONB64, "webauthn.create", st["challenge"], expectedOrigin, st["rp_id"]); err != nil {
		return nil, err
	}
	spkiBytes, err := decodeBase64Flexible(publicKeySPKIB64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid publicKeySpki base64", errs.ErrValidation)
	}
	pub, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: unsupported WebAuthn public key format", errs.ErrValidation)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("%w: WebAuthn public key must be ECDSA P-256 or Ed25519", errs.ErrValidation)
	}

	cred := &domain.WebAuthnCredential{
		ID:           newUUIDv7String(),
		UserID:       userID,
		Label:        nonEmpty(strings.TrimSpace(label), "Passkey"),
		CredentialID: strings.TrimSpace(credentialID),
		PublicKey:    spkiBytes,
		SignCounter:  0,
		CreatedAt:    time.Now().UTC(),
	}
	if err := runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if err := u.mfaExtRepo.CreateWebAuthnCredential(txCtx, cred); err != nil {
			return err
		}
		return u.userRepo.SetMFAEnabled(txCtx, userID, true)
	}); err != nil {
		return nil, err
	}
	return cred, nil
}

func (u *mfaPhase2Usecase) DeleteWebAuthnCredential(ctx context.Context, userID, methodID string) error {
	if u.mfaExtRepo == nil {
		return errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(methodID) == "" {
		return fmt.Errorf("%w: passkey id required", errs.ErrValidation)
	}
	return u.mfaExtRepo.DeleteWebAuthnCredential(ctx, userID, methodID)
}

func (u *mfaPhase2Usecase) BeginWebAuthnAssertion(ctx context.Context, userID, rpID string) (*domain.WebAuthnBeginResponse, error) {
	if u.mfaExtRepo == nil || u.sessionStore == nil {
		return nil, errs.ErrServiceUnavailable
	}
	creds, err := u.mfaExtRepo.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, fmt.Errorf("%w: no passkeys registered for this account", errs.ErrNotFound)
	}
	allowIDs := make([]string, 0, len(creds))
	for _, c := range creds {
		allowIDs = append(allowIDs, c.CredentialID)
	}
	challengeID := newUUIDv7String()
	challenge := randomBase64URL(32)
	rpID = nonEmpty(rpID, "localhost")
	payload, _ := json.Marshal(map[string]string{
		"user_id":   userID,
		"challenge": challenge,
		"kind":      "assert",
		"rp_id":     rpID,
	})
	if err := u.sessionStore.SaveOIDCState(ctx, "webauthn:"+challengeID, string(payload), 5*time.Minute); err != nil {
		return nil, errs.ErrServiceUnavailable
	}
	return &domain.WebAuthnBeginResponse{
		ChallengeID: challengeID,
		Challenge:   challenge,
		RPID:        rpID,
		AllowIDs:    allowIDs,
	}, nil
}

func (u *mfaPhase2Usecase) FinishWebAuthnAssertion(
	ctx context.Context,
	userID, sessionID, challengeID, credentialID, clientDataJSONB64, authenticatorDataB64, signatureB64, expectedOrigin string,
) error {
	if u.mfaExtRepo == nil || u.sessionStore == nil {
		return errs.ErrServiceUnavailable
	}
	if strings.TrimSpace(sessionID) == "" {
		return errs.ErrUnauthorized
	}
	rawState, err := u.sessionStore.ConsumeOIDCState(ctx, "webauthn:"+strings.TrimSpace(challengeID))
	if err != nil {
		return errs.ErrServiceUnavailable
	}
	if rawState == "" {
		return errs.ErrUnauthorized
	}
	var st map[string]string
	if err := json.Unmarshal([]byte(rawState), &st); err != nil || st["user_id"] != userID || st["kind"] != "assert" {
		return errs.ErrUnauthorized
	}

	if err := validateWebAuthnClientData(clientDataJSONB64, "webauthn.get", st["challenge"], expectedOrigin, st["rp_id"]); err != nil {
		return err
	}
	clientDataRaw, err := decodeBase64Flexible(clientDataJSONB64)
	if err != nil {
		return errs.ErrUnauthorized
	}
	authData, err := decodeBase64Flexible(authenticatorDataB64)
	if err != nil || len(authData) < 37 {
		return fmt.Errorf("%w: invalid authenticatorData", errs.ErrUnauthorized)
	}
	if st["rp_id"] != "" {
		rpHash := sha256.Sum256([]byte(st["rp_id"]))
		if !bytes.Equal(authData[:32], rpHash[:]) {
			return fmt.Errorf("%w: rpIdHash mismatch", errs.ErrUnauthorized)
		}
	}
	const presenceAndVerification = 0x05
	if authData[32]&presenceAndVerification != presenceAndVerification {
		return fmt.Errorf("%w: authenticator must verify user presence and identity", errs.ErrUnauthorized)
	}
	signCount := uint64(binary.BigEndian.Uint32(authData[33:37]))

	cred, err := u.mfaExtRepo.GetWebAuthnCredentialByCredID(ctx, userID, strings.TrimSpace(credentialID))
	if err != nil {
		return err
	}
	if cred == nil {
		return errs.ErrUnauthorized
	}
	if signCount > 0 && cred.SignCounter > 0 && signCount <= cred.SignCounter {
		return fmt.Errorf("%w: passkey sign counter replay detected", errs.ErrUnauthorized)
	}

	sigBytes, err := decodeBase64Flexible(signatureB64)
	if err != nil {
		return errs.ErrUnauthorized
	}
	pub, err := x509.ParsePKIXPublicKey(cred.PublicKey)
	if err != nil {
		return errs.ErrUnauthorized
	}

	clientHash := sha256.Sum256(clientDataRaw)
	signedPayload := append(append([]byte{}, authData...), clientHash[:]...)
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(signedPayload)
		if !ecdsa.VerifyASN1(key, digest[:], sigBytes) {
			return fmt.Errorf("%w: invalid WebAuthn signature", errs.ErrUnauthorized)
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(key, signedPayload, sigBytes) {
			return fmt.Errorf("%w: invalid WebAuthn signature", errs.ErrUnauthorized)
		}
	default:
		return errs.ErrUnauthorized
	}

	if signCount > cred.SignCounter {
		if err := u.mfaExtRepo.UpdateWebAuthnSignCounter(ctx, cred.ID, signCount); err != nil {
			return err
		}
	}
	return u.sessionStore.MarkSessionMFA(ctx, sessionID, time.Now().UTC())
}

func validateWebAuthnClientData(clientDataJSONB64, expectedType, expectedChallenge, expectedOrigin, rpID string) error {
	raw, err := decodeBase64Flexible(clientDataJSONB64)
	if err != nil {
		return fmt.Errorf("%w: invalid clientDataJson", errs.ErrValidation)
	}
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("%w: malformed clientDataJson", errs.ErrValidation)
	}
	if cd.Type != expectedType || cd.Challenge != expectedChallenge || cd.CrossOrigin {
		return errs.ErrUnauthorized
	}
	origin, err := url.Parse(cd.Origin)
	if expectedOrigin == "" || cd.Origin != expectedOrigin || err != nil || origin.Hostname() != rpID {
		return errs.ErrUnauthorized
	}
	return nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}

func generateRecoveryCode() (string, error) {
	buf := make([]byte, 8)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(recoveryCodeAlphabet))))
		if err != nil {
			return "", err
		}
		buf[i] = recoveryCodeAlphabet[n.Int64()]
	}
	return string(buf[:4]) + "-" + string(buf[4:]), nil
}

func canonicalRecoveryInput(userID, code string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	return "rc:" + userID + ":" + norm
}
