package domain

import (
	"context"
	"time"
)

type TokenResponse struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int
	SessionID    string
	User         *IAMUser
}

type Session struct {
	ID               string
	CreatedAt        time.Time
	TenantID         string
	UserID           string
	ActorType        string
	FamilyID         string
	DeviceID         string
	Device           string
	DeviceType       string
	IPAddress        string
	Location         string
	AccessTokenHash  string
	RefreshTokenHash string
	MFAVerifiedAt    *time.Time
	RotatedAt        *time.Time
	IsConsumed       bool
	IsRevoked        bool
	IdleExpiresAt    time.Time
	LastActiveAt     time.Time
	ExpiresAt        time.Time
	IsCurrent        bool
}

type TokenValidator interface {
	ValidateToken(tokenString string) (userID string, role string, kycStatus string, err error)
}

type PendingRegistration struct {
	ID                string
	TenantID          string
	NormalizedContact string
	ContactBlindIdx   string
	Channel           string // "email" | "phone"
	OTPHash           string
	DeviceID          string
	PayloadEnc        string
	AttemptCount      int
	ExpiresAt         time.Time
	VerifiedAt        *time.Time
	CreatedAt         time.Time
}

type UserConsent struct {
	ID            string
	UserID        string
	PolicyType    string // "tos" | "privacy" | "kyc" | "arthapay"
	PolicyVersion string
	IPAddress     string
	AcceptedAt    time.Time
}

type UserMFAMethod struct {
	ID           string
	UserID       string
	MethodType   string // "totp" | "webauthn" | "recovery_code"
	SecretEnc    string
	LastTOTPStep int64
	IsVerified   bool
	CreatedAt    time.Time
}

type CredentialVerification struct {
	ID               string
	UserID           string
	Purpose          string // "password_reset" | "contact_change_email" | "contact_change_phone"
	TargetContactEnc string
	TargetBlindIdx   string
	OTPHash          string
	AttemptCount     int
	ExpiresAt        time.Time
	ConsumedAt       *time.Time
	CreatedAt        time.Time
}

type SessionRepository interface {
	Create(ctx context.Context, session *Session) error
	CreateWithTokenIndex(ctx context.Context, session *Session, accessHash, refreshHash string, accessExp, refreshExp time.Time) error
	GetByID(ctx context.Context, id string) (*Session, error)
	GetByIDPartitioned(ctx context.Context, id string, createdAt time.Time) (*Session, error)
	GetByRefreshTokenHash(ctx context.Context, tokenHash string) (*Session, error)
	LookupTokenIndex(ctx context.Context, tokenHash string) (sessionID string, sessionCreatedAt time.Time, tokenKind string, expiresAt time.Time, found bool, err error)
	RotateSessionTokens(ctx context.Context, sessionID string, createdAt time.Time, oldRefreshHash, newAccessHash, newRefreshHash string, newAccessExp, newRefreshExp time.Time) error
	ListByUserID(ctx context.Context, userID string) ([]Session, error)
	Revoke(ctx context.Context, id string) error
	RevokePartitioned(ctx context.Context, id string, createdAt time.Time) error
	RevokeFamily(ctx context.Context, familyID string) error
	RevokeAllByUserID(ctx context.Context, userID string) error
	RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string) error
}

type CredentialRepository interface {
	CreatePendingRegistration(ctx context.Context, reg *PendingRegistration) error
	GetLatestPendingRegistration(ctx context.Context, tenantID, blindIdx string) (*PendingRegistration, error)
	MarkPendingRegistrationVerified(ctx context.Context, id string) error
	IncrementPendingAttempts(ctx context.Context, id string) error

	RecordConsents(ctx context.Context, consents []UserConsent) error

	UpsertTOTPMethod(ctx context.Context, method *UserMFAMethod) error
	GetTOTPMethod(ctx context.Context, userID string) (*UserMFAMethod, error)
	UpdateTOTPStepAndVerify(ctx context.Context, id string, step int64) error

	AddPasswordHistory(ctx context.Context, userID, passwordHash string) error
	ListRecentPasswordHashes(ctx context.Context, userID string, limit int) ([]string, error)

	CreateCredentialVerification(ctx context.Context, v *CredentialVerification) error
	GetLatestCredentialVerification(ctx context.Context, userID, purpose string) (*CredentialVerification, error)
	ConsumeCredentialVerification(ctx context.Context, id string) error
}

type AuthUsecase interface {
	Login(ctx context.Context, email, password string) (*TokenResponse, error)
	RegisterCustomer(ctx context.Context, name, email, password, phone string) (*TokenResponse, error)
	Logout(ctx context.Context, token string) error
	Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error)
	Me(ctx context.Context, token string) (*IAMUser, error)
	GetSessions(ctx context.Context, userID string) ([]Session, error)
	TerminateSession(ctx context.Context, userID, sessionID string) error
}

type RegisterRequestInput struct {
	TenantSlug string
	Name       string
	Email      string
	Phone      string
	Password   string
	Channel    string // "email" | "phone"
	DeviceID   string
	IPAddress  string
	AcceptTOS  bool
	TOSVersion string
}

type VerifyRegistrationInput struct {
	TenantSlug     string
	Contact        string
	OTPCode        string
	DeviceID       string
	DeviceName     string
	DeviceType     string
	IPAddress      string
	IdempotencyKey string
}

type LoginV1Input struct {
	TenantSlug      string
	Identifier      string
	Password        string
	TOTPCode        string
	DeviceID        string
	DeviceName      string
	DeviceType      string
	AttestationHash string
	IPAddress       string
}

type RefreshV1Input struct {
	RefreshToken    string
	DeviceID        string
	AttestationHash string
}

// AuthV1Usecase defines the full Fase 1 CIAM Opaque Token & 4-Device lifecycle contract.
type AuthV1Usecase interface {
	Register(ctx context.Context, in RegisterRequestInput) error
	VerifyRegistration(ctx context.Context, in VerifyRegistrationInput) (*TokenResponse, error)
	Login(ctx context.Context, in LoginV1Input) (*TokenResponse, error)
	Refresh(ctx context.Context, in RefreshV1Input) (*TokenResponse, error)
	Logout(ctx context.Context, rawAccessToken string) error
	Me(ctx context.Context, userID, tenantID string) (*IAMUser, error)
	ListActiveSessions(ctx context.Context, userID, currentSessionID string) ([]Session, error)
	RevokeSession(ctx context.Context, userID, targetSessionID string, isLimitedToken bool, coolingOffUntil *time.Time) error

	ForgotPassword(ctx context.Context, tenantSlug, email, ip string) error
	ResetPassword(ctx context.Context, email, otpCode, newPassword, totpCode string) error
	ChangePassword(ctx context.Context, userID, currentSessionID, currentPassword, newPassword, totpCode string) error

	EnrollTOTP(ctx context.Context, userID, accountLabel string) (secretBase32, otpauthURI string, err error)
	VerifyTOTP(ctx context.Context, userID, sessionID string, sessionCreatedAt time.Time, code string) error

	RequestContactChange(ctx context.Context, userID, channel, newValue, currentPassword, totpCode string) error
	VerifyContactChange(ctx context.Context, userID, channel, otpCode string) error
}
