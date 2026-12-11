package domain

import (
	"context"
	"time"
)

type IAMUser struct {
	ID              string
	DefaultTenantID string
	Name            string
	Username        string
	Email           string
	EmailBlindIdx   string
	EmailEnc        string
	PasswordHash    string
	Phone           string
	PhoneBlindIdx   string
	PhoneEnc        string
	Role            string
	Status          string
	KYCStatus       string
	Department      string
	WalletRef       string
	UserDEKKMSRef   string
	UserDEKErasedAt *time.Time
	RiskScore       int
	MFAEnabled      bool
	MFASecret       string
	UserType        string
	TenantID        string
	IsVerified      bool
	FailedAttempts  int
	LockedUntil     *time.Time
	CoolingOffUntil *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type UserFilter struct {
	Search     string
	Role       string
	Status     string
	Department string
	UserType   string
	TenantID   string
	Limit      int
	Offset     int
}

type UserRepository interface {
	GetByID(ctx context.Context, id string) (*IAMUser, error)
	GetByIDInTenant(ctx context.Context, tenantID, userID string) (*IAMUser, error)
	GetByEmail(ctx context.Context, email string) (*IAMUser, error)
	GetByEmailBlindIdx(ctx context.Context, blindIdx string) (*IAMUser, error)
	GetByPhoneBlindIdx(ctx context.Context, blindIdx string) (*IAMUser, error)
	GetByUsername(ctx context.Context, username string) (*IAMUser, error)
	List(ctx context.Context, filter UserFilter) ([]IAMUser, int, error)
	Store(ctx context.Context, user *IAMUser) error
	Update(ctx context.Context, user *IAMUser) error
	Delete(ctx context.Context, id string) error
	UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error
	UpdatePassword(ctx context.Context, id, passwordHash string, coolingOffUntil *time.Time) error
	UpdateContact(ctx context.Context, id, channel, encryptedVal, blindIdx string, coolingOffUntil time.Time) error
	SetMFAEnabled(ctx context.Context, id string, enabled bool) error
}

// UserAccountLifecycleRepository handles Fase 2 wallet linkage and DEK cryptographic erasure.
type UserAccountLifecycleRepository interface {
	UpdateWalletRef(ctx context.Context, userID, walletRef string) error
	EraseUserDEKAndClose(ctx context.Context, userID string, erasedAt time.Time) error
}

type UserUsecase interface {
	FetchDirectories(ctx context.Context, filter UserFilter) ([]IAMUser, int, error)
	GetPrincipal(ctx context.Context, id string) (*IAMUser, error)
	EnrollPrincipal(ctx context.Context, name, email, role, department, operator string) (*IAMUser, error)
	PatchPrincipal(ctx context.Context, id string, status, kycStatus *string, riskScore *int, mfaEnabled *bool, operator string) (*IAMUser, error)
	DecommissionPrincipal(ctx context.Context, id, operator string) error
	ExportCSVStream(ctx context.Context, filter UserFilter) ([]IAMUser, error)
}
