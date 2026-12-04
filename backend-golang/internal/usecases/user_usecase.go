package usecases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

const (
	defaultPassword   = "password123"
	roleAdministrator = "Administrator"
)

type userUsecase struct {
	userRepo  domain.UserRepository
	auditRepo domain.AuditRepository
}

// NewUserUsecase creates a new UserUsecase instance
func NewUserUsecase(ur domain.UserRepository, ar domain.AuditRepository) domain.UserUsecase {
	return &userUsecase{
		userRepo:  ur,
		auditRepo: ar,
	}
}

func (u *userUsecase) FetchDirectories(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, int, error) {
	return u.userRepo.List(ctx, filter)
}

func (u *userUsecase) EnrollPrincipal(ctx context.Context, name, email, role, department, operator string) (*domain.IAMUser, error) {
	if name == "" || email == "" || role == "" || department == "" {
		return nil, fmt.Errorf("%w: insufficient enrollment credentials provided", errs.ErrBadRequest)
	}

	existingUser, err := u.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if existingUser != nil {
		return nil, fmt.Errorf("%w: user with email already exists", errs.ErrConflict)
	}

	passwordHash, err := security.HashPassword(defaultPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to hash default password: %w", err)
	}

	cleanUsername := strings.ToLower(strings.ReplaceAll(name, " ", ""))
	if len(cleanUsername) > 15 {
		cleanUsername = cleanUsername[:15]
	}

	now := time.Now()
	randomID := generateRandomID("usr")

	newUser := &domain.IAMUser{
		ID:           randomID,
		Name:         name,
		Username:     cleanUsername,
		Email:        email,
		PasswordHash: passwordHash,
		Phone:        "+1 (555) 012-7492",
		Role:         role,
		Status:       statusActive,
		KYCStatus:    kycPending,
		Department:   department,
		RiskScore:    15,
		MFAEnabled:   false,
		UserType:     "workforce",
		TenantID:     "default",
		IsVerified:   true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := u.userRepo.Store(ctx, newUser); err != nil {
		return nil, err
	}

	u.recordAuditLog(ctx, operator, fmt.Sprintf("Enrolled Subject Principal (Role: %s)", role), name, "Medium")

	return newUser, nil
}

func (u *userUsecase) PatchPrincipal(ctx context.Context, id string, status, kycStatus *string, riskScore *int, mfaEnabled *bool, operator string) (*domain.IAMUser, error) {
	existingUser, err := u.userRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if existingUser == nil {
		return nil, errs.ErrNotFound
	}

	changes := u.applyUserChanges(existingUser, status, kycStatus, riskScore, mfaEnabled)
	if len(changes) == 0 {
		return existingUser, nil
	}

	if err := u.userRepo.Update(ctx, existingUser); err != nil {
		return nil, err
	}

	severity := u.determinePatchSeverity(status, riskScore, kycStatus)
	actionText := fmt.Sprintf("Attributes Patch: [%s]", strings.Join(changes, " | "))
	u.recordAuditLog(ctx, operator, actionText, existingUser.Name, severity)

	return existingUser, nil
}

func (u *userUsecase) applyUserChanges(user *domain.IAMUser, status, kycStatus *string, riskScore *int, mfaEnabled *bool) []string {
	var changes []string

	if status != nil && *status != user.Status {
		changes = append(changes, fmt.Sprintf("Status altered from '%s' to '%s'", user.Status, *status))
		user.Status = *status
	}
	if kycStatus != nil && *kycStatus != user.KYCStatus {
		changes = append(changes, fmt.Sprintf("KYC updated to '%s'", *kycStatus))
		user.KYCStatus = *kycStatus
	}
	if riskScore != nil && *riskScore != user.RiskScore {
		safeScore := *riskScore
		if safeScore < 0 {
			safeScore = 0
		} else if safeScore > 100 {
			safeScore = 100
		}
		changes = append(changes, fmt.Sprintf("Risk shifted from %d%% to %d%%", user.RiskScore, safeScore))
		user.RiskScore = safeScore
	}
	if mfaEnabled != nil && *mfaEnabled != user.MFAEnabled {
		changes = append(changes, fmt.Sprintf("MFA switch shifted to %v", *mfaEnabled))
		user.MFAEnabled = *mfaEnabled
	}

	return changes
}

func (u *userUsecase) determinePatchSeverity(status *string, riskScore *int, kycStatus *string) string {
	if status != nil && *status == "Banned" {
		return "Critical"
	}
	if riskScore != nil && *riskScore > 75 {
		return "High"
	}
	if kycStatus != nil {
		return "Medium"
	}
	return "Low"
}

func (u *userUsecase) DecommissionPrincipal(ctx context.Context, id, operator string) error {
	existingUser, err := u.userRepo.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if existingUser == nil {
		return errs.ErrNotFound
	}

	if err := u.userRepo.Delete(ctx, id); err != nil {
		return err
	}

	u.recordAuditLog(ctx, operator, "Permanent Governance Offboarding (Account Decommissioned)", existingUser.Name, "Critical")
	return nil
}

func (u *userUsecase) ExportCSVStream(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, error) {
	csvFilter := filter
	csvFilter.Limit = 0
	csvFilter.Offset = 0

	users, _, err := u.userRepo.List(ctx, csvFilter)
	return users, err
}

func (u *userUsecase) recordAuditLog(ctx context.Context, actor, action, target, severity string) {
	if u.auditRepo == nil {
		return
	}

	if actor == "" {
		actor = "system_operator"
	}

	audit := &domain.AuditLog{
		ID:             generateRandomID("log"),
		Timestamp:      time.Now(),
		ActorID:        actor,
		ActorUsername:  actor,
		Action:         action,
		TargetResource: target,
		Severity:       severity,
		IPAddress:      "127.0.0.1",
	}

	_ = u.auditRepo.Store(ctx, audit)
}
