package usecases

import (
	"context"
	"errors"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type mockUserRepo struct {
	users  map[string]*domain.IAMUser
	errGet error
}

func (m *mockUserRepo) GetByID(ctx context.Context, id string) (*domain.IAMUser, error) {
	if m.errGet != nil {
		return nil, m.errGet
	}
	user, exists := m.users[id]
	if !exists {
		return nil, nil
	}
	u := *user
	return &u, nil
}

func (m *mockUserRepo) GetByIDInTenant(ctx context.Context, tid, id string) (*domain.IAMUser, error) {
	u, err := m.GetByID(ctx, id)
	if err != nil || u == nil {
		return nil, err
	}
	if u.TenantID != "" && u.TenantID != tid {
		return nil, nil
	}
	return u, nil
}

func (m *mockUserRepo) GetByEmail(ctx context.Context, email string) (*domain.IAMUser, error) {
	for _, u := range m.users {
		if u.Email == email {
			res := *u
			return &res, nil
		}
	}
	return nil, nil
}

func (m *mockUserRepo) GetByUsername(ctx context.Context, username string) (*domain.IAMUser, error) {
	return nil, nil
}

func (m *mockUserRepo) List(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, int, error) {
	var res []domain.IAMUser
	for _, u := range m.users {
		if filter.TenantID != "" && u.TenantID != "" && u.TenantID != filter.TenantID {
			continue
		}
		res = append(res, *u)
	}
	return res, len(res), nil
}

func (m *mockUserRepo) Store(ctx context.Context, user *domain.IAMUser) error {
	m.users[user.ID] = user
	return nil
}

func (m *mockUserRepo) Update(ctx context.Context, user *domain.IAMUser) error {
	if _, ok := m.users[user.ID]; !ok {
		return errors.New("user not found in update")
	}
	m.users[user.ID] = user
	return nil
}

func (m *mockUserRepo) UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error {
	if u, ok := m.users[id]; ok {
		u.FailedAttempts = attempts
		u.LockedUntil = lockedUntil
	}
	return nil
}

func (m *mockUserRepo) Delete(ctx context.Context, id string) error {
	delete(m.users, id)
	return nil
}

func (m *mockUserRepo) GetByEmailBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	return m.GetByEmail(ctx, blindIdx)
}

func (m *mockUserRepo) GetByPhoneBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	return nil, nil
}

func (m *mockUserRepo) UpdatePassword(ctx context.Context, id, passwordHash string, coolingOffUntil *time.Time) error {
	return nil
}

func (m *mockUserRepo) UpdateContact(ctx context.Context, id, channel, encryptedVal, blindIdx string, coolingOffUntil time.Time) error {
	return nil
}

func (m *mockUserRepo) SetMFAEnabled(ctx context.Context, id string, enabled bool) error {
	return nil
}

type mockAuditRepo struct {
	storedLogs []*domain.AuditLog
}

func (m *mockAuditRepo) Store(ctx context.Context, log *domain.AuditLog) error {
	if log.CurrentHash == "" {
		log.CurrentHash = domain.ComputeAuditRecordHash(log)
	}
	m.storedLogs = append(m.storedLogs, log)
	return nil
}

func (m *mockAuditRepo) List(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditLog, error) {
	out := make([]domain.AuditLog, 0, len(m.storedLogs))
	for _, l := range m.storedLogs {
		if filter.TenantID != "" && l.TenantID != filter.TenantID {
			continue
		}
		if filter.Severity != "" && l.Severity != filter.Severity {
			continue
		}
		out = append(out, *l)
	}
	return out, nil
}

func (m *mockAuditRepo) GetLatestLog(ctx context.Context) (*domain.AuditLog, error) {
	if len(m.storedLogs) == 0 {
		return nil, nil
	}
	return m.storedLogs[len(m.storedLogs)-1], nil
}

func (m *mockAuditRepo) GetLatestLogInTenant(ctx context.Context, tenantID string) (*domain.AuditLog, error) {
	for i := len(m.storedLogs) - 1; i >= 0; i-- {
		if tenantID == "" || m.storedLogs[i].TenantID == tenantID {
			return m.storedLogs[i], nil
		}
	}
	return nil, nil
}

func TestUserUsecaseEnrollAndDirectories(t *testing.T) {
	userRepo := &mockUserRepo{users: make(map[string]*domain.IAMUser)}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "admin-1",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	user, err := u.EnrollPrincipal(ctx, "John Doe", "john@example.com", "", "Finance", "spoofed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil || user.Name != "John Doe" || user.TenantID != "ten-1" {
		t.Errorf("expected John Doe created in ten-1, got %+v", user)
	}
	if user.PasswordHash != "" || user.Phone != "" {
		t.Errorf("expected no hardcoded default password/phone on enrolled user")
	}

	if len(auditRepo.storedLogs) != 1 || auditRepo.storedLogs[0].ActorID != "admin-1" {
		t.Errorf("expected 1 audit log attributed to authenticated actor admin-1, got %+v", auditRepo.storedLogs)
	}

	dirs, count, err := u.FetchDirectories(ctx, domain.UserFilter{})
	if err != nil || count != 1 || len(dirs) != 1 {
		t.Errorf("expected 1 user in directory, got %d", count)
	}
}

func TestUserUsecasePatchPrincipalAuditAlertAndGuards(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-101": {ID: "usr-101", TenantID: "ten-1", DefaultTenantID: "ten-1", Name: "Alice", Status: "Active", RiskScore: 20},
			"usr-t2":  {ID: "usr-t2", TenantID: "ten-2", DefaultTenantID: "ten-2", Name: "Bob", Status: "Active"},
		},
	}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "sec-1",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	// KYC update must be blocked on directory patch
	kycVerified := "Verified"
	if _, err := u.PatchPrincipal(ctx, "usr-101", nil, &kycVerified, nil, nil, ""); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when patching kycStatus via /users, got %v", err)
	}

	// Cross-tenant patch must return ErrNotFound
	newStatus := "Banned"
	if _, err := u.PatchPrincipal(ctx, "usr-t2", &newStatus, nil, nil, nil, ""); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant user patch, got %v", err)
	}

	newScore := 90
	updated, err := u.PatchPrincipal(ctx, "usr-101", &newStatus, nil, &newScore, nil, "spoofed")
	if err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}
	if updated.Status != "Banned" || updated.RiskScore != 90 {
		t.Errorf("expected status Banned and risk 90, got %v", updated)
	}
	if len(auditRepo.storedLogs) != 1 || auditRepo.storedLogs[0].Severity != "CRITICAL" {
		t.Fatalf("expected 1 CRITICAL audit log, got %+v", auditRepo.storedLogs)
	}
}

func TestUserUsecaseDecommissionPrincipalAuditAlert(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-202": {ID: "usr-202", TenantID: "ten-1", DefaultTenantID: "ten-1", Name: "Bob", Status: "Active"},
		},
	}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "admin-1",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	// Self-decommission must be blocked
	if err := u.DecommissionPrincipal(ctx, "admin-1", ""); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict on self-decommission, got %v", err)
	}

	if err := u.DecommissionPrincipal(ctx, "usr-202", "spoofed"); err != nil {
		t.Fatalf("unexpected error during decommissioning: %v", err)
	}
	if userRepo.users["usr-202"] == nil || userRepo.users["usr-202"].Status != "Deactivated" {
		t.Fatalf("expected soft-deactivated user record retained in DB, got %+v", userRepo.users["usr-202"])
	}
	if len(auditRepo.storedLogs) != 1 || auditRepo.storedLogs[0].Severity != "CRITICAL" {
		t.Fatalf("expected 1 CRITICAL decommission log, got %+v", auditRepo.storedLogs)
	}
}

func TestUserUsecaseExportCSVStream(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-1": {ID: "usr-1", TenantID: "ten-1", Name: "User 1"},
			"usr-2": {ID: "usr-2", TenantID: "ten-2", Name: "User 2"},
		},
	}
	u := NewUserUsecase(userRepo, &mockAuditRepo{})
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "admin-1",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	stream, err := u.ExportCSVStream(ctx, domain.UserFilter{Limit: 10})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(stream) != 1 || stream[0].ID != "usr-1" {
		t.Errorf("expected 1 tenant-1 user exported in CSV stream, got %+v", stream)
	}
}
