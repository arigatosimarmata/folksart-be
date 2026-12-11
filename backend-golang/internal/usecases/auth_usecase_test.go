package usecases

import (
	"context"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type mockUserRepoForAuth struct {
	users map[string]*domain.IAMUser
}

func (m *mockUserRepoForAuth) GetByID(ctx context.Context, id string) (*domain.IAMUser, error) {
	if u, ok := m.users[id]; ok {
		return u, nil
	}
	return nil, nil
}
func (m *mockUserRepoForAuth) GetByIDInTenant(ctx context.Context, _, id string) (*domain.IAMUser, error) {
	return m.GetByID(ctx, id)
}

func (m *mockUserRepoForAuth) GetByEmail(ctx context.Context, email string) (*domain.IAMUser, error) {
	for _, u := range m.users {
		if u.Email == email {
			return u, nil
		}
	}
	return nil, nil
}

func (m *mockUserRepoForAuth) GetByUsername(ctx context.Context, username string) (*domain.IAMUser, error) {
	return nil, nil
}

func (m *mockUserRepoForAuth) List(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, int, error) {
	return nil, 0, nil
}

func (m *mockUserRepoForAuth) Store(ctx context.Context, u *domain.IAMUser) error {
	m.users[u.ID] = u
	return nil
}

func (m *mockUserRepoForAuth) Update(ctx context.Context, u *domain.IAMUser) error {
	m.users[u.ID] = u
	return nil
}

func (m *mockUserRepoForAuth) UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error {
	if u, ok := m.users[id]; ok {
		u.FailedAttempts = attempts
		u.LockedUntil = lockedUntil
	}
	return nil
}

func (m *mockUserRepoForAuth) Delete(ctx context.Context, id string) error {
	delete(m.users, id)
	return nil
}

func (m *mockUserRepoForAuth) GetByEmailBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	return m.GetByEmail(ctx, blindIdx)
}

func (m *mockUserRepoForAuth) GetByPhoneBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	return nil, nil
}

func (m *mockUserRepoForAuth) UpdatePassword(ctx context.Context, id, passwordHash string, coolingOffUntil *time.Time) error {
	return nil
}

func (m *mockUserRepoForAuth) UpdateContact(ctx context.Context, id, channel, encryptedVal, blindIdx string, coolingOffUntil time.Time) error {
	return nil
}

func (m *mockUserRepoForAuth) SetMFAEnabled(ctx context.Context, id string, enabled bool) error {
	return nil
}

type mockSessionRepoForAuth struct {
	sessions map[string]*domain.Session
}

func (m *mockSessionRepoForAuth) Create(ctx context.Context, session *domain.Session) error {
	m.sessions[session.ID] = session
	return nil
}

func (m *mockSessionRepoForAuth) GetByID(ctx context.Context, id string) (*domain.Session, error) {
	if s, ok := m.sessions[id]; ok {
		return s, nil
	}
	return nil, nil
}

func (m *mockSessionRepoForAuth) GetByRefreshTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error) {
	return nil, nil
}

func (m *mockSessionRepoForAuth) ListByUserID(ctx context.Context, userID string) ([]domain.Session, error) {
	var list []domain.Session
	for _, s := range m.sessions {
		if s.UserID == userID {
			list = append(list, *s)
		}
	}
	return list, nil
}

func (m *mockSessionRepoForAuth) Revoke(ctx context.Context, id string) error {
	delete(m.sessions, id)
	return nil
}

func (m *mockSessionRepoForAuth) RevokeAllByUserID(ctx context.Context, userID string) error {
	for k, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, k)
		}
	}
	return nil
}
func (m *mockSessionRepoForAuth) RevokeByUserInTenant(ctx context.Context, _, userID string) error {
	return m.RevokeAllByUserID(ctx, userID)
}

func (m *mockSessionRepoForAuth) CreateWithTokenIndex(ctx context.Context, session *domain.Session, _, _ string, _, _ time.Time) error {
	return m.Create(ctx, session)
}

func (m *mockSessionRepoForAuth) GetByIDPartitioned(ctx context.Context, id string, _ time.Time) (*domain.Session, error) {
	return m.GetByID(ctx, id)
}

func (m *mockSessionRepoForAuth) LookupTokenIndex(ctx context.Context, _ string) (string, time.Time, string, time.Time, bool, error) {
	return "", time.Time{}, "", time.Time{}, false, nil
}

func (m *mockSessionRepoForAuth) RotateSessionTokens(ctx context.Context, _ string, _ time.Time, _, _, _ string, _, _ time.Time) error {
	return nil
}

func (m *mockSessionRepoForAuth) RevokePartitioned(ctx context.Context, id string, _ time.Time) error {
	return m.Revoke(ctx, id)
}

func (m *mockSessionRepoForAuth) RevokeFamily(ctx context.Context, _ string) error {
	return nil
}

func (m *mockSessionRepoForAuth) RevokeOtherUserSessions(ctx context.Context, _, _ string) error {
	return nil
}

func (m *mockSessionRepoForAuth) HasRecentDevice(context.Context, string, string, time.Time) (bool, error) {
	return false, nil
}

type mockWalletClientForAuth struct {
	provisionedUsers []string
}

func (m *mockWalletClientForAuth) CreateWallet(ctx context.Context, userID, currency string) error {
	m.provisionedUsers = append(m.provisionedUsers, userID)
	return nil
}

func TestAuthUsecaseLogin(t *testing.T) {
	pwHash, _ := security.HashPassword("secret123")
	userRepo := &mockUserRepoForAuth{
		users: map[string]*domain.IAMUser{
			"usr-admin": {
				ID:           "usr-admin",
				Name:         "Admin",
				Email:        "admin@example.com",
				PasswordHash: pwHash,
				Role:         "Administrator",
				Status:       "Active",
				KYCStatus:    "Verified",
			},
		},
	}
	sessionRepo := &mockSessionRepoForAuth{sessions: make(map[string]*domain.Session)}
	walletClient := &mockWalletClientForAuth{}
	u := NewAuthUsecase(userRepo, sessionRepo, walletClient)
	ctx := context.Background()

	tests := []struct {
		name        string
		email       string
		password    string
		expectError bool
	}{
		{"Empty credentials", "", "", true},
		{"User not found", "unknown@example.com", "secret123", true},
		{"Invalid password", "admin@example.com", "wrongpass", true},
		{"Valid credentials", "admin@example.com", "secret123", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := u.Login(ctx, tt.email, tt.password)
			if (err != nil) != tt.expectError {
				t.Fatalf("expected error: %v, got: %v", tt.expectError, err)
			}
			if !tt.expectError && (res == nil || res.AccessToken == "") {
				t.Errorf("expected valid token response, got nil")
			}
		})
	}
}

func TestAuthUsecaseMeAndSessions(t *testing.T) {
	userRepo := &mockUserRepoForAuth{
		users: map[string]*domain.IAMUser{
			"usr-admin": {ID: "usr-admin", Email: "admin@example.com", Role: "Administrator", KYCStatus: "Verified"},
		},
	}
	sessionRepo := &mockSessionRepoForAuth{
		sessions: map[string]*domain.Session{
			"sess-1": {ID: "sess-1", UserID: "usr-admin", Device: "Chrome"},
		},
	}
	walletClient := &mockWalletClientForAuth{}
	u := NewAuthUsecase(userRepo, sessionRepo, walletClient)
	ctx := context.Background()

	token, _ := security.GenerateToken("usr-admin", "Administrator", "Verified")
	user, err := u.Me(ctx, token)
	if err != nil || user == nil || user.ID != "usr-admin" {
		t.Fatalf("expected usr-admin, got %v (err: %v)", user, err)
	}

	sessions, err := u.GetSessions(ctx, "usr-admin")
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d (err: %v)", len(sessions), err)
	}

	if err := u.TerminateSession(ctx, "usr-admin", "sess-1"); err != nil {
		t.Errorf("unexpected terminate session error: %v", err)
	}
}

func TestAuthUsecaseRegisterCustomer(t *testing.T) {
	userRepo := &mockUserRepoForAuth{users: make(map[string]*domain.IAMUser)}
	sessionRepo := &mockSessionRepoForAuth{sessions: make(map[string]*domain.Session)}
	walletClient := &mockWalletClientForAuth{}
	u := NewAuthUsecase(userRepo, sessionRepo, walletClient)
	ctx := context.Background()

	t.Run("Missing credentials", func(t *testing.T) {
		_, err := u.RegisterCustomer(ctx, "", "", "", "")
		if err == nil {
			t.Errorf("expected error for empty credentials")
		}
	})

	t.Run("Valid customer registration and wallet provisioning", func(t *testing.T) {
		res, err := u.RegisterCustomer(ctx, "Sarah Consumer", "sarah@ciam.org", "pass1234", "+62812345678")
		if err != nil {
			t.Fatalf("unexpected register error: %v", err)
		}
		if res == nil || res.User.UserType != "customer" {
			t.Errorf("expected customer userType, got %v", res.User)
		}
		if len(walletClient.provisionedUsers) != 1 {
			t.Errorf("expected 1 provisioned wallet, got %d", len(walletClient.provisionedUsers))
		}
	})
}
