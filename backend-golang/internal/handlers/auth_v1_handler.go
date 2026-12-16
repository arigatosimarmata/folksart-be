package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"github.com/gofiber/fiber/v2"
)

type AuthV1Handler struct {
	uc                domain.AuthV1Usecase
	mfa2              domain.MFAPhase2Usecase
	acceptanceWindow  time.Duration
	onAcceptanceError func(operation string)
}

func NewAuthV1Handler(uc domain.AuthV1Usecase, acceptanceWindow time.Duration, onAcceptanceError func(string)) *AuthV1Handler {
	return &AuthV1Handler{uc: uc, acceptanceWindow: acceptanceWindow, onAcceptanceError: onAcceptanceError}
}

func (h *AuthV1Handler) WithMFAPhase2(mfa2 domain.MFAPhase2Usecase) *AuthV1Handler {
	h.mfa2 = mfa2
	return h
}

// A bounded response window hides differences from account lookup, password hashing,
// and synchronous OTP delivery. Invalid request and tenant errors remain reportable.
func (h *AuthV1Handler) acceptAnonymous(c *fiber.Ctx, operation, message string, work func(context.Context) error) error {
	readyAt := time.Now().Add(h.acceptanceWindow)
	parent := c.UserContext()
	ctx, cancel := context.WithDeadline(parent, readyAt.Add(-h.acceptanceWindow/8))
	err := work(ctx)
	cancel()
	if errors.Is(err, errs.ErrBadRequest) || errors.Is(err, errs.ErrValidation) ||
		errors.Is(err, errs.ErrNotFound) || errors.Is(err, errs.ErrForbidden) {
		return httputil.WriteErrorResponse(c, err)
	}
	if err != nil && h.onAcceptanceError != nil {
		h.onAcceptanceError(operation)
	}
	timer := time.NewTimer(time.Until(readyAt))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-parent.Done():
	}
	return httputil.WriteAcceptedResponse(c, message, nil, nil)
}

// Register godoc
// @Summary Register CIAM customer (202 anti-enumeration)
// @Description Initiate customer registration under consumer tenant and dispatch verification OTP
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param X-Device-Id header string true "Persistent device identifier"
// @Param X-App-Attestation header string false "App attestation token"
// @Param request body dto.RegisterV1Request true "Registration payload"
// @Success 202 {object} httputil.Response
// @Failure 400 {object} httputil.Response
// @Router /auth/register [post]
func (h *AuthV1Handler) Register(c *fiber.Ctx) error {
	var req dto.RegisterV1Request
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	input := domain.RegisterRequestInput{
		TenantSlug: req.TenantSlug,
		Name:       req.Name,
		Email:      req.Email,
		Phone:      req.Phone,
		Password:   req.Password,
		Channel:    req.Channel,
		DeviceID:   c.Get("X-Device-Id"),
		IPAddress:  c.IP(),
		AcceptTOS:  req.AcceptTOS,
		TOSVersion: req.TOSVersion,
	}
	return h.acceptAnonymous(c, "register", "If registration is eligible, a verification code has been dispatched",
		func(ctx context.Context) error { return h.uc.Register(ctx, input) })
}

// VerifyRegistration godoc
// @Summary Verify registration OTP & issue tokens
// @Description Verify registration OTP code, create user & membership atomically, and return opaque tokens
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param X-Device-Id header string true "Persistent device identifier"
// @Param Idempotency-Key header string false "Idempotency key"
// @Param request body dto.VerifyRegistrationV1Request true "OTP verification payload"
// @Success 200 {object} httputil.Response{data=dto.TokenV1Response}
// @Failure 400 {object} httputil.Response
// @Router /auth/register/verify [post]
func (h *AuthV1Handler) VerifyRegistration(c *fiber.Ctx) error {
	var req dto.VerifyRegistrationV1Request
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := h.uc.VerifyRegistration(c.UserContext(), domain.VerifyRegistrationInput{
		TenantSlug:     req.TenantSlug,
		Contact:        req.Contact,
		OTPCode:        req.OTPCode,
		DeviceID:       c.Get("X-Device-Id"),
		DeviceName:     req.DeviceName,
		DeviceType:     req.DeviceType,
		IPAddress:      c.IP(),
		IdempotencyKey: c.Get("Idempotency-Key"),
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Registration verified", toTokenV1DTO(resp), nil)
}

// Login godoc
// @Summary Customer login (opaque tokens + 4-device Lua quota)
// @Description Authenticate principal with password/TOTP and issue versioned opaque tokens (returns 409 MAX_DEVICES_REACHED when 4 slots are full)
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param X-Device-Id header string true "Persistent device identifier"
// @Param X-App-Attestation header string false "App attestation token"
// @Param request body dto.LoginV1Request true "Login payload"
// @Success 200 {object} httputil.Response{data=dto.TokenV1Response}
// @Failure 401 {object} httputil.Response
// @Failure 409 {object} httputil.Response
// @Router /auth/login [post]
func (h *AuthV1Handler) Login(c *fiber.Ctx) error {
	var req dto.LoginV1Request
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	ident := req.Identifier
	if ident == "" {
		ident = req.Email
	}
	resp, err := h.uc.Login(c.UserContext(), domain.LoginV1Input{
		TenantSlug:      req.TenantSlug,
		Identifier:      ident,
		Password:        req.Password,
		TOTPCode:        req.TOTPCode,
		RecoveryCode:    req.RecoveryCode,
		DeviceID:        c.Get("X-Device-Id"),
		DeviceName:      req.DeviceName,
		DeviceType:      req.DeviceType,
		AttestationHash: hashAttestation(c.Get("X-App-Attestation")),
		IPAddress:       c.IP(),
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Login successful", toTokenV1DTO(resp), nil)
}

// Refresh godoc
// @Summary Refresh opaque token (RTR + grace window)
// @Description Rotate refresh token within device-bound family with reuse detection
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param X-Device-Id header string true "Persistent device identifier"
// @Param X-App-Attestation header string false "App attestation token"
// @Param request body dto.RefreshV1Request true "Refresh token payload"
// @Success 200 {object} httputil.Response{data=dto.TokenV1Response}
// @Failure 401 {object} httputil.Response
// @Router /auth/refresh [post]
func (h *AuthV1Handler) Refresh(c *fiber.Ctx) error {
	var req dto.RefreshV1Request
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	resp, err := h.uc.Refresh(c.UserContext(), domain.RefreshV1Input{
		RefreshToken:    req.RefreshToken,
		DeviceID:        c.Get("X-Device-Id"),
		AttestationHash: hashAttestation(c.Get("X-App-Attestation")),
	})
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Token refreshed", toTokenV1DTO(resp), nil)
}

// Logout godoc
// @Summary Logout active session
// @Description Revoke current session and remove opaque token from Redis immediately
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/logout [post]
func (h *AuthV1Handler) Logout(c *fiber.Ctx) error {
	raw := strings.TrimSpace(strings.TrimPrefix(c.Get("Authorization"), "Bearer "))
	if err := h.uc.Logout(c.UserContext(), raw); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Logout successful", nil, nil)
}

// Me godoc
// @Summary Get current authenticated profile
// @Description Return decrypted profile, actor type, tenant ID, MFA status, KYC status, and cooling-off timestamp
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response{data=dto.CurrentUserResponse}
// @Security BearerAuth
// @Router /auth/me [get]
func (h *AuthV1Handler) Me(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	u, err := h.uc.Me(c.UserContext(), actor.UserID, actor.TenantID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := dto.CurrentUserResponse{
		UserResponse: toUserDTO(u),
		Phone:        u.Phone,
		ActorType:    actor.ActorType,
		MFAEnabled:   u.MFAEnabled,
		WalletRef:    u.WalletRef,
		Scopes:       append([]string{}, actor.Scopes...),
	}
	if u.CoolingOffUntil != nil {
		until := u.CoolingOffUntil.UTC().Format(time.RFC3339)
		out.CoolingOffUntil = &until
	}
	return httputil.WriteSuccessResponse(c, "Success", out, nil)
}

// Sessions godoc
// @Summary List active device sessions
// @Description List up to 4 active device sessions (accepts full Bearer or 409 limited_action_token)
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response{data=[]dto.SessionResponse}
// @Security BearerAuth
// @Router /sessions [get]
func (h *AuthV1Handler) Sessions(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	sessions, err := h.uc.ListActiveSessions(c.UserContext(), actor.UserID, actor.SessionID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	out := make([]dto.SessionResponse, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, dto.SessionResponse{
			ID:           s.ID,
			Device:       s.Device,
			IPAddress:    s.IPAddress,
			Location:     s.Location,
			CreatedAt:    s.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			LastActiveAt: s.LastActiveAt.UTC().Format("2006-01-02T15:04:05Z"),
			IsCurrent:    s.IsCurrent,
		})
	}
	return httputil.WriteSuccessResponse(c, "Active sessions", out, nil)
}

// RevokeSession godoc
// @Summary Revoke a device session
// @Description Revoke a target active device session and release its slot (accepts full Bearer or limited_action_token)
// @Tags Auth & Sessions
// @Produce json
// @Param session_id path string true "Session ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /sessions/{session_id} [delete]
func (h *AuthV1Handler) RevokeSession(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	targetID := c.Params("session_id")
	if err := h.uc.RevokeSession(c.UserContext(), actor.UserID, targetID, actor.IsLimitedToken, actor.CoolingOffUntil); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Session revoked", nil, nil)
}

// ForgotPassword godoc
// @Summary Request password reset OTP (anti-enumeration)
// @Description Dispatch password reset OTP if account exists (always responds 202 Accepted)
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.ForgotPasswordRequest true "Forgot password payload"
// @Success 202 {object} httputil.Response
// @Router /auth/password/forgot [post]
func (h *AuthV1Handler) ForgotPassword(c *fiber.Ctx) error {
	var req dto.ForgotPasswordRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	return h.acceptAnonymous(c, "password_forgot", "If account exists, password reset instructions have been sent",
		func(ctx context.Context) error { return h.uc.ForgotPassword(ctx, req.TenantSlug, req.Email, c.IP()) })
}

// ResetPassword godoc
// @Summary Reset password using OTP
// @Description Reset Argon2id password hash, revoke all sessions, and activate security cooling-off
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.ResetPasswordRequest true "Reset password payload"
// @Success 200 {object} httputil.Response
// @Failure 400 {object} httputil.Response
// @Router /auth/password/reset [post]
func (h *AuthV1Handler) ResetPassword(c *fiber.Ctx) error {
	var req dto.ResetPasswordRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.ResetPassword(c.UserContext(), req.Email, req.OTPCode, req.NewPassword, req.TOTPCode); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Password reset successfully", nil, nil)
}

// ChangePassword godoc
// @Summary Change password (authenticated)
// @Description Verify current password (and TOTP if MFA enabled), update password, and revoke other devices
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.ChangePasswordRequest true "Change password payload"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/password/change [post]
func (h *AuthV1Handler) ChangePassword(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	var req dto.ChangePasswordRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.ChangePassword(c.UserContext(), actor.UserID, actor.SessionID, req.CurrentPassword, req.NewPassword, req.TOTPCode); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Password changed successfully", nil, nil)
}

// EnrollTOTP godoc
// @Summary Initiate TOTP MFA enrollment
// @Description Generate RFC 6238 TOTP secret and otpauth provisioning URI
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response{data=map[string]string}
// @Security BearerAuth
// @Router /auth/mfa/enroll [post]
func (h *AuthV1Handler) EnrollTOTP(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	secret, uri, err := h.uc.EnrollTOTP(c.UserContext(), actor.UserID, "")
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "TOTP enrollment initiated", map[string]string{
		"secret":     secret,
		"otpauthUri": uri,
	}, nil)
}

// VerifyTOTP godoc
// @Summary Verify and enable TOTP MFA
// @Description Verify 6-digit TOTP code and mark TOTP MFA active on the principal
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.VerifyTOTPRequest true "TOTP verification code"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/verify [post]
func (h *AuthV1Handler) VerifyTOTP(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	var req dto.VerifyTOTPRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.VerifyTOTP(c.UserContext(), actor.UserID, actor.SessionID, actor.SessionCreatedAt, req.Code); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "TOTP verified and enabled", nil, nil)
}

// RequestContactChange godoc
// @Summary Request email or phone change
// @Description Validate current password (+ Step-Up MFA if enabled) and dispatch OTP to new contact
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.ContactChangeRequest true "Contact change request"
// @Success 202 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/contact/change/request [post]
func (h *AuthV1Handler) RequestContactChange(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	var req dto.ContactChangeRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.RequestContactChange(c.UserContext(), actor.UserID, req.Channel, req.NewValue, req.CurrentPassword, req.TOTPCode); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteAcceptedResponse(c, "Verification OTP dispatched to new contact", nil, nil)
}

// VerifyContactChange godoc
// @Summary Verify contact change OTP & activate 24h cooling-off
// @Description Confirm OTP sent to new contact, update identity contact, and start 24h security cooling-off
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.ContactChangeVerifyRequest true "Contact change verification"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/contact/change/verify [post]
func (h *AuthV1Handler) VerifyContactChange(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	var req dto.ContactChangeVerifyRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.VerifyContactChange(c.UserContext(), actor.UserID, req.Channel, req.OTPCode); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Contact updated; 24h cooling-off period activated", nil, nil)
}

// MFAMethods godoc
// @Summary List registered MFA methods
// @Description Return TOTP, WebAuthn passkeys, and remaining recovery codes for the authenticated user
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/methods [get]
func (h *AuthV1Handler) MFAMethods(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	summary, err := h.mfa2.ListMFAMethods(c.UserContext(), actor.UserID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	passkeys := make([]map[string]any, 0, len(summary.Passkeys))
	for _, p := range summary.Passkeys {
		passkeys = append(passkeys, map[string]any{
			"id":           p.ID,
			"label":        p.Label,
			"credentialId": p.CredentialID,
			"signCounter":  p.SignCounter,
			"createdAt":    p.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return httputil.WriteSuccessResponse(c, "MFA methods", map[string]any{
		"totpEnabled":            summary.TOTPEnabled,
		"recoveryCodesRemaining": summary.RecoveryCodesRemaining,
		"passkeys":               passkeys,
	}, nil)
}

// GenerateRecoveryCodes godoc
// @Summary Generate single-use MFA recovery codes
// @Description Issue single-use recovery codes (requires Step-Up MFA < 5m and no active cooling-off)
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/recovery-codes [post]
func (h *AuthV1Handler) GenerateRecoveryCodes(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	codes, err := h.mfa2.GenerateRecoveryCodes(c.UserContext(), actor.UserID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Recovery codes generated", map[string]any{
		"codes": codes,
		"count": len(codes),
	}, nil)
}

// BeginWebAuthnRegister godoc
// @Summary Begin WebAuthn passkey registration
// @Description Start FIDO2/WebAuthn passkey registration challenge (requires Step-Up MFA)
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/webauthn/register/begin [post]
func (h *AuthV1Handler) BeginWebAuthnRegister(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	rpID, ok := webAuthnRP(c.Get("Origin"))
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	res, err := h.mfa2.BeginWebAuthnRegistration(c.UserContext(), actor.UserID, rpID, "FolksArt IAM")
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "WebAuthn registration challenge", map[string]any{
		"challengeId": res.ChallengeID,
		"challenge":   res.Challenge,
		"rpId":        res.RPID,
		"rpName":      res.RPName,
		"userId":      res.UserID,
		"userName":    res.UserName,
	}, nil)
}

// FinishWebAuthnRegister godoc
// @Summary Finish WebAuthn passkey registration
// @Description Complete FIDO2/WebAuthn passkey registration using signed clientDataJSON & public key
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.WebAuthnRegisterFinishRequest true "WebAuthn registration finish"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/webauthn/register/finish [post]
func (h *AuthV1Handler) FinishWebAuthnRegister(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	origin := c.Get("Origin")
	if _, ok := webAuthnRP(origin); !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	var req dto.WebAuthnRegisterFinishRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	cred, err := h.mfa2.FinishWebAuthnRegistration(
		c.UserContext(), actor.UserID, req.ChallengeID, req.Label, req.CredentialID, req.ClientDataJSON, req.PublicKeySPKI, origin,
	)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Passkey registered", map[string]any{
		"id":           cred.ID,
		"label":        cred.Label,
		"credentialId": cred.CredentialID,
		"createdAt":    cred.CreatedAt.UTC().Format(time.RFC3339),
	}, nil)
}

// DeleteWebAuthn godoc
// @Summary Remove registered WebAuthn passkey
// @Description Delete a registered WebAuthn credential (requires Step-Up MFA)
// @Tags Auth & Sessions
// @Produce json
// @Param id path string true "Passkey Method ID"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/webauthn/{id} [delete]
func (h *AuthV1Handler) DeleteWebAuthn(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	if err := h.mfa2.DeleteWebAuthnCredential(c.UserContext(), actor.UserID, c.Params("id")); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Passkey removed", nil, nil)
}

// BeginWebAuthnAuth godoc
// @Summary Begin WebAuthn passkey assertion
// @Description Generate FIDO2/WebAuthn assertion challenge for step-up authentication
// @Tags Auth & Sessions
// @Produce json
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/webauthn/authenticate/begin [post]
func (h *AuthV1Handler) BeginWebAuthnAuth(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	rpID, ok := webAuthnRP(c.Get("Origin"))
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	res, err := h.mfa2.BeginWebAuthnAssertion(c.UserContext(), actor.UserID, rpID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "WebAuthn assertion challenge", map[string]any{
		"challengeId": res.ChallengeID,
		"challenge":   res.Challenge,
		"rpId":        res.RPID,
		"allowIds":    res.AllowIDs,
	}, nil)
}

// FinishWebAuthnAuth godoc
// @Summary Finish WebAuthn passkey assertion
// @Description Verify WebAuthn assertion and refresh session MFA verification timestamp
// @Tags Auth & Sessions
// @Accept json
// @Produce json
// @Param request body dto.WebAuthnAssertFinishRequest true "WebAuthn assertion finish"
// @Success 200 {object} httputil.Response
// @Security BearerAuth
// @Router /auth/mfa/webauthn/authenticate/finish [post]
func (h *AuthV1Handler) FinishWebAuthnAuth(c *fiber.Ctx) error {
	if h.mfa2 == nil {
		return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
	}
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	origin := c.Get("Origin")
	if _, ok := webAuthnRP(origin); !ok {
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
	var req dto.WebAuthnAssertFinishRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.mfa2.FinishWebAuthnAssertion(
		c.UserContext(), actor.UserID, actor.SessionID, req.ChallengeID, req.CredentialID, req.ClientDataJSON, req.AuthenticatorData, req.Signature, origin,
	); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Passkey verification completed", nil, nil)
}

func webAuthnRP(rawOrigin string) (string, bool) {
	origin, err := url.Parse(rawOrigin)
	if err != nil || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return "", false
	}
	host := origin.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	return host, origin.Scheme == "https" || (origin.Scheme == "http" && loopback)
}

func toTokenV1DTO(r *domain.TokenResponse) dto.TokenV1Response {
	if r == nil {
		return dto.TokenV1Response{}
	}
	out := dto.TokenV1Response{
		AccessToken:  r.AccessToken,
		RefreshToken: r.RefreshToken,
		TokenType:    r.TokenType,
		ExpiresIn:    r.ExpiresIn,
		SessionID:    r.SessionID,
	}
	if r.User != nil {
		out.User = toUserDTO(r.User)
	}
	return out
}

func hashAttestation(att string) string {
	if strings.TrimSpace(att) == "" {
		return "none"
	}
	sum := sha256.Sum256([]byte(att))
	return hex.EncodeToString(sum[:])
}
