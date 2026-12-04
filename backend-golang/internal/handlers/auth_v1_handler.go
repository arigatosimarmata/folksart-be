package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/dto"
	"github.com/gofiber/fiber/v2"
)

type AuthV1Handler struct {
	uc domain.AuthV1Usecase
}

func NewAuthV1Handler(uc domain.AuthV1Usecase) *AuthV1Handler {
	return &AuthV1Handler{uc: uc}
}

func (h *AuthV1Handler) Register(c *fiber.Ctx) error {
	var req dto.RegisterV1Request
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.Register(c.UserContext(), domain.RegisterRequestInput{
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
	}); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	// Uniform 202 Accepted (SEC-01 anti-enumeration).
	return httputil.WriteAcceptedResponse(c, "If registration is eligible, a verification code has been dispatched", nil, nil)
}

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

func (h *AuthV1Handler) Logout(c *fiber.Ctx) error {
	raw := strings.TrimSpace(strings.TrimPrefix(c.Get("Authorization"), "Bearer "))
	if err := h.uc.Logout(c.UserContext(), raw); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Logout successful", nil, nil)
}

func (h *AuthV1Handler) Me(c *fiber.Ctx) error {
	actor, ok := ctxutil.GetActor(c.UserContext())
	if !ok {
		return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
	}
	u, err := h.uc.Me(c.UserContext(), actor.UserID, actor.TenantID)
	if err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteSuccessResponse(c, "Success", toUserDTO(u), nil)
}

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

func (h *AuthV1Handler) ForgotPassword(c *fiber.Ctx) error {
	var req dto.ForgotPasswordRequest
	if err := c.BodyParser(&req); err != nil {
		return httputil.WriteErrorResponse(c, errs.ErrBadRequest)
	}
	if err := h.uc.ForgotPassword(c.UserContext(), req.TenantSlug, req.Email, c.IP()); err != nil {
		return httputil.WriteErrorResponse(c, err)
	}
	return httputil.WriteAcceptedResponse(c, "If account exists, password reset instructions have been sent", nil, nil)
}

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
