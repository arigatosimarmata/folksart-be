package usecases

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

const (
	roleCustomer         = "VerifiedCustomer"
	statusActive         = "Active"
	kycPending           = "Pending"
	deptExternal         = "External"
	tenantPublicCIAM     = "public-ciam"
	maxFailedAttempts    = 5
	lockoutDurationHours = 1
)

type authUsecase struct {
	userRepo     domain.UserRepository
	sessionRepo  domain.SessionRepository
	walletClient domain.WalletClient
}

// NewAuthUsecase creates a new AuthUsecase instance
func NewAuthUsecase(ur domain.UserRepository, sr domain.SessionRepository, wc domain.WalletClient) domain.AuthUsecase {
	return &authUsecase{
		userRepo:     ur,
		sessionRepo:  sr,
		walletClient: wc,
	}
}

func (u *authUsecase) Login(ctx context.Context, email, password string) (*domain.TokenResponse, error) {
	if email == "" || password == "" {
		return nil, fmt.Errorf("%w: credentials required", errs.ErrBadRequest)
	}

	user, err := u.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrUnauthorized
	}

	if err := u.checkLockout(user); err != nil {
		return nil, err
	}

	if !security.CheckPasswordHash(password, user.PasswordHash) {
		_ = u.handleFailedLogin(ctx, user)
		return nil, errs.ErrUnauthorized
	}

	_ = u.userRepo.UpdateFailedAttempts(ctx, user.ID, 0, nil)

	accessToken, err := security.GenerateToken(user.ID, user.Role, user.KYCStatus)
	if err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}

	rawRefreshToken, refreshTokenHash, err := security.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	sessionID := generateRandomID("sess")
	now := time.Now()
	newSession := &domain.Session{
		ID:               sessionID,
		UserID:           user.ID,
		RefreshTokenHash: refreshTokenHash,
		Device:           "Corporate Web Console",
		IPAddress:        "127.0.0.1",
		Location:         "Corporate Headquarters",
		ExpiresAt:        now.Add(7 * 24 * time.Hour),
		IsRevoked:        false,
		CreatedAt:        now,
		LastActiveAt:     now,
		IsCurrent:        true,
	}

	if u.sessionRepo != nil {
		_ = u.sessionRepo.Create(ctx, newSession)
	}

	return &domain.TokenResponse{
		AccessToken:  accessToken,
		RefreshToken: rawRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    900, // 15 minutes
		User:         user,
	}, nil
}

func (u *authUsecase) checkLockout(user *domain.IAMUser) error {
	if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
		return errs.ErrAccountLocked
	}
	return nil
}

func (u *authUsecase) handleFailedLogin(ctx context.Context, user *domain.IAMUser) error {
	attempts := user.FailedAttempts + 1
	var lockedUntil *time.Time

	if attempts >= maxFailedAttempts {
		t := time.Now().Add(lockoutDurationHours * time.Hour)
		lockedUntil = &t
	}

	return u.userRepo.UpdateFailedAttempts(ctx, user.ID, attempts, lockedUntil)
}

func (u *authUsecase) RegisterCustomer(ctx context.Context, name, email, password, phone string) (*domain.TokenResponse, error) {
	if name == "" || email == "" || password == "" {
		return nil, fmt.Errorf("%w: insufficient registration credentials provided", errs.ErrBadRequest)
	}

	existingUser, err := u.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if existingUser != nil {
		return nil, fmt.Errorf("%w: email already registered", errs.ErrConflict)
	}

	passwordHash, err := security.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	cleanUsername := strings.ToLower(strings.ReplaceAll(name, " ", ""))
	if len(cleanUsername) > 15 {
		cleanUsername = cleanUsername[:15]
	}

	randomID := generateRandomID("cust")
	now := time.Now()

	newUser := &domain.IAMUser{
		ID:           randomID,
		Name:         name,
		Username:     cleanUsername,
		Email:        email,
		PasswordHash: passwordHash,
		Phone:        phone,
		Role:         roleCustomer,
		Status:       statusActive,
		KYCStatus:    kycPending,
		Department:   deptExternal,
		RiskScore:    5,
		MFAEnabled:   false,
		UserType:     "customer",
		TenantID:     tenantPublicCIAM,
		IsVerified:   false,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := u.userRepo.Store(ctx, newUser); err != nil {
		return nil, err
	}

	// Auto-provision initial customer wallet via ArthaPay outbound client adapter
	if u.walletClient != nil {
		_ = u.walletClient.CreateWallet(ctx, newUser.ID, "USD")
	}

	accessToken, err := security.GenerateToken(newUser.ID, newUser.Role, newUser.KYCStatus)
	if err != nil {
		return nil, err
	}

	return &domain.TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   900,
		User:        newUser,
	}, nil
}

func (u *authUsecase) Logout(ctx context.Context, token string) error {
	claims, err := security.ValidateToken(token)
	if err != nil {
		return nil
	}

	if u.sessionRepo != nil {
		_ = u.sessionRepo.RevokeAllByUserID(ctx, claims.UserID)
	}
	return nil
}

func (u *authUsecase) Refresh(ctx context.Context, refreshToken string) (*domain.TokenResponse, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("%w: refresh token required", errs.ErrBadRequest)
	}
	return nil, nil
}

func (u *authUsecase) Me(ctx context.Context, token string) (*domain.IAMUser, error) {
	claims, err := security.ValidateToken(token)
	if err != nil {
		return nil, errs.ErrUnauthorized
	}

	user, err := u.userRepo.GetByID(ctx, claims.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}

	return user, nil
}

func (u *authUsecase) GetSessions(ctx context.Context, userID string) ([]domain.Session, error) {
	if u.sessionRepo == nil {
		return []domain.Session{}, nil
	}
	return u.sessionRepo.ListByUserID(ctx, userID)
}

func (u *authUsecase) TerminateSession(ctx context.Context, userID, sessionID string) error {
	if u.sessionRepo == nil {
		return nil
	}
	return u.sessionRepo.Revoke(ctx, sessionID)
}

func generateRandomID(prefix string) string {
	bytes := make([]byte, 4)
	_, _ = rand.Read(bytes)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(bytes))
}
