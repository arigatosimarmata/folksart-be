package usecases

import (
	"context"
	"errors"
	"testing"
	"time"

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
	m.storedLogs = append(m.storedLogs, log)
	return nil
}

func (m *mockAuditRepo) List(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditLog, error) {
	return nil, nil
}

func (m *mockAuditRepo) GetLatestLog(ctx context.Context) (*domain.AuditLog, error) {
	return nil, nil
}

func TestUserUsecaseEnrollAndDirectories(t *testing.T) {
	userRepo := &mockUserRepo{users: make(map[string]*domain.IAMUser)}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := context.Background()

	user, err := u.EnrollPrincipal(ctx, "John Doe", "john@example.com", "Analyst", "Finance", "admin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil || user.Name != "John Doe" {
		t.Errorf("expected John Doe created, got %v", user)
	}

	if len(auditRepo.storedLogs) != 1 {
		t.Errorf("expected 1 audit log created during enrollment, got %d", len(auditRepo.storedLogs))
	}

	dirs, count, err := u.FetchDirectories(ctx, domain.UserFilter{})
	if err != nil || count != 1 || len(dirs) != 1 {
		t.Errorf("expected 1 user in directory, got %d", count)
	}
}

func TestUserUsecasePatchPrincipalAuditAlert(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-101": {ID: "usr-101", Name: "Alice", Status: "Active", RiskScore: 20},
		},
	}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := context.Background()

	newStatus := "Banned"
	newScore := 90
	updated, err := u.PatchPrincipal(ctx, "usr-101", &newStatus, nil, &newScore, nil, "security-officer")
	if err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}
	if updated.Status != "Banned" || updated.RiskScore != 90 {
		t.Errorf("expected status Banned and risk 90, got %v", updated)
	}

	if len(auditRepo.storedLogs) != 1 {
		t.Fatalf("CRITICAL RULE VIOLATION: expected alert/audit notification on update, got 0 logs")
	}
	log := auditRepo.storedLogs[0]
	if log.Severity != "Critical" {
		t.Errorf("expected Critical severity for banning account, got %s", log.Severity)
	}
}

func TestUserUsecaseDecommissionPrincipalAuditAlert(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-202": {ID: "usr-202", Name: "Bob", Status: "Active"},
		},
	}
	auditRepo := &mockAuditRepo{}
	u := NewUserUsecase(userRepo, auditRepo)
	ctx := context.Background()

	err := u.DecommissionPrincipal(ctx, "usr-202", "admin-1")
	if err != nil {
		t.Fatalf("unexpected error during decommissioning: %v", err)
	}

	if len(auditRepo.storedLogs) != 1 {
		t.Fatalf("CRITICAL RULE VIOLATION: expected alert/audit notification on delete, got 0 logs")
	}
	log := auditRepo.storedLogs[0]
	if log.Severity != "Critical" {
		t.Errorf("expected Critical decommission log, got %v", log)
	}
}

func TestUserUsecaseExportCSVStream(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-1": {ID: "usr-1", Name: "User 1"},
		},
	}
	u := NewUserUsecase(userRepo, &mockAuditRepo{})
	ctx := context.Background()

	stream, err := u.ExportCSVStream(ctx, domain.UserFilter{Limit: 10})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(stream) != 1 {
		t.Errorf("expected 1 user exported in CSV stream, got %d", len(stream))
	}
}
