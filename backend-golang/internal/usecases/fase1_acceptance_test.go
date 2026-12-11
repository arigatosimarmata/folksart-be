package usecases

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

// In-memory fakes implementing Fase 1 repository ports cleanly for deterministic acceptance testing.
type memUoW struct{}

func (u *memUoW) Execute(ctx context.Context, fn domain.TxFunc) error { return fn(ctx) }

type memTenantRepo struct {
	mu          sync.Mutex
	tenants     map[string]*domain.Tenant
	idps        map[string]*domain.TenantIDPConfig
	memberships map[string]*domain.TenantMembership
	authZRepo   *memAuthZRepo
}

func newMemTenantRepo() *memTenantRepo {
	tid := "0193a800-0000-7000-8000-000000000001"
	return &memTenantRepo{
		tenants: map[string]*domain.Tenant{
			tid: {ID: tid, Slug: "folksart_consumer", Name: "Consumer", Status: "active", TenantAuthZVersion: 1, SecurityPolicyJSON: `{}`},
		},
		idps:        map[string]*domain.TenantIDPConfig{},
		memberships: map[string]*domain.TenantMembership{},
	}
}

func (r *memTenantRepo) CreateTenant(_ context.Context, t *domain.Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tenants[t.ID] = t
	return nil
}
func (r *memTenantRepo) GetTenantByID(_ context.Context, id string) (*domain.Tenant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tenants[id], nil
}
func (r *memTenantRepo) GetTenantBySlug(_ context.Context, slug string) (*domain.Tenant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.tenants {
		if t.Slug == slug {
			return t, nil
		}
	}
	return nil, nil
}
func (r *memTenantRepo) UpdateSecurityPolicy(_ context.Context, tid, pol string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tenants[tid]
	t.SecurityPolicyJSON = pol
	t.TenantAuthZVersion++
	return t.TenantAuthZVersion, nil
}
func (r *memTenantRepo) UpdateTenantStatus(_ context.Context, tid, status string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tenants[tid]
	t.Status = status
	t.TenantAuthZVersion++
	if r.authZRepo != nil {
		r.authZRepo.mu.Lock()
		for _, st := range r.authZRepo.states {
			if st != nil && st.TenantID == tid {
				st.TenantStatus = status
				st.TenantVersion = t.TenantAuthZVersion
			}
		}
		r.authZRepo.mu.Unlock()
	}
	return t.TenantAuthZVersion, nil
}
func (r *memTenantRepo) GetIDPConfig(_ context.Context, tid, alias string) (*domain.TenantIDPConfig, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.idps[tid+":"+alias], nil
}
func (r *memTenantRepo) UpsertIDPConfig(_ context.Context, cfg *domain.TenantIDPConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.idps[cfg.TenantID+":"+cfg.ProviderAlias] = cfg
	return nil
}
func (r *memTenantRepo) CreateMembership(_ context.Context, m *domain.TenantMembership) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.memberships[m.TenantID+":"+m.UserID] = m
	if r.authZRepo != nil {
		tVer := int64(1)
		tStatus := "active"
		if t := r.tenants[m.TenantID]; t != nil {
			if t.TenantAuthZVersion > 0 {
				tVer = t.TenantAuthZVersion
			}
			if t.Status != "" {
				tStatus = t.Status
			}
		}
		r.authZRepo.mu.Lock()
		if r.authZRepo.states == nil {
			r.authZRepo.states = map[string]*domain.MemberAuthZState{}
		}
		mVer := m.AuthZVersion
		if mVer <= 0 {
			mVer = 1
		}
		r.authZRepo.states[m.TenantID+":"+m.UserID] = &domain.MemberAuthZState{
			MembershipID:     m.ID,
			TenantID:         m.TenantID,
			UserID:           m.UserID,
			MemberVersion:    mVer,
			TenantVersion:    tVer,
			TenantStatus:     tStatus,
			MembershipStatus: m.Status,
			Permissions:      []string{},
		}
		r.authZRepo.mu.Unlock()
	}
	return nil
}
func (r *memTenantRepo) GetMembership(_ context.Context, tid, uid string) (*domain.TenantMembership, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memberships[tid+":"+uid], nil
}
func (r *memTenantRepo) BumpMembershipAuthZVersion(_ context.Context, mid string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.memberships {
		if m.ID == mid {
			m.AuthZVersion++
			return m.AuthZVersion, nil
		}
	}
	return 1, nil
}
func (r *memTenantRepo) UpdateMembershipStatusAndBumpEpoch(_ context.Context, mid, status, dept string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.memberships {
		if m.ID == mid {
			if status != "" {
				m.Status = status
			}
			if dept != "" {
				m.Department = dept
			}
			m.AuthZVersion++
			return m.AuthZVersion, nil
		}
	}
	return 1, nil
}

type memCredRepo struct {
	mu      sync.Mutex
	pending []*domain.PendingRegistration
	totp    map[string]*domain.UserMFAMethod
	verifs  []*domain.CredentialVerification
	pwdHist map[string][]string
}

func newMemCredRepo() *memCredRepo {
	return &memCredRepo{
		totp:    map[string]*domain.UserMFAMethod{},
		pwdHist: map[string][]string{},
	}
}
func (r *memCredRepo) CreatePendingRegistration(_ context.Context, reg *domain.PendingRegistration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = append(r.pending, reg)
	return nil
}
func (r *memCredRepo) GetLatestPendingRegistration(_ context.Context, tid, blind, deviceID string) (*domain.PendingRegistration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.pending) - 1; i >= 0; i-- {
		p := r.pending[i]
		if p.TenantID == tid && p.ContactBlindIdx == blind && p.DeviceID == deviceID {
			copy := *p
			return &copy, nil
		}
	}
	return nil, nil
}
func (r *memCredRepo) MarkPendingRegistrationVerified(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	for _, p := range r.pending {
		if p.ID == id && p.VerifiedAt == nil && p.ExpiresAt.After(now) {
			p.VerifiedAt = &now
			return nil
		}
	}
	return errs.ErrUnauthorized
}
func (r *memCredRepo) ReservePendingOTPAttempt(_ context.Context, id string, limit int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.pending {
		if p.ID == id && p.VerifiedAt == nil && p.ExpiresAt.After(time.Now()) && p.AttemptCount < limit {
			p.AttemptCount++
			return nil
		}
	}
	return errs.ErrUnauthorized
}
func (r *memCredRepo) RecordConsents(_ context.Context, _ []domain.UserConsent) error {
	return nil
}
func (r *memCredRepo) UpsertTOTPMethod(_ context.Context, m *domain.UserMFAMethod) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.totp[m.UserID] = m
	return nil
}
func (r *memCredRepo) GetTOTPMethod(_ context.Context, uid string) (*domain.UserMFAMethod, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.totp[uid], nil
}
func (r *memCredRepo) UpdateTOTPStepAndVerify(_ context.Context, id string, step int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.totp {
		if m.ID == id {
			m.LastTOTPStep = step
			m.IsVerified = true
		}
	}
	return nil
}
func (r *memCredRepo) AddPasswordHistory(_ context.Context, uid, h string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pwdHist[uid] = append([]string{h}, r.pwdHist[uid]...)
	return nil
}
func (r *memCredRepo) ListRecentPasswordHashes(_ context.Context, uid string, limit int) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.pwdHist[uid]
	if len(list) > limit {
		return list[:limit], nil
	}
	return list, nil
}
func (r *memCredRepo) CreateCredentialVerification(_ context.Context, v *domain.CredentialVerification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verifs = append(r.verifs, v)
	return nil
}
func (r *memCredRepo) GetLatestCredentialVerification(_ context.Context, uid, purpose string) (*domain.CredentialVerification, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.verifs) - 1; i >= 0; i-- {
		v := r.verifs[i]
		if v.UserID == uid && v.Purpose == purpose {
			copy := *v
			return &copy, nil
		}
	}
	return nil, nil
}
func (r *memCredRepo) ConsumeCredentialVerification(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	for _, v := range r.verifs {
		if v.ID == id && v.ConsumedAt == nil && v.ExpiresAt.After(now) {
			v.ConsumedAt = &now
			return nil
		}
	}
	return errs.ErrUnauthorized
}
func (r *memCredRepo) ReserveCredentialOTPAttempt(_ context.Context, id string, limit int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.verifs {
		if v.ID == id && v.ConsumedAt == nil && v.ExpiresAt.After(time.Now()) && v.AttemptCount < limit {
			v.AttemptCount++
			return nil
		}
	}
	return errs.ErrUnauthorized
}

type memOutboxRepo struct {
	mu     sync.Mutex
	events []*domain.OutboxEvent
}

func (r *memOutboxRepo) Enqueue(_ context.Context, ev *domain.OutboxEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

type memIdemRepo struct {
	mu      sync.Mutex
	records map[string]*domain.IdempotencyRecord
}

func (r *memIdemRepo) Acquire(_ context.Context, scope, key, reqHash string, lockTTL time.Duration) (*domain.IdempotencyRecord, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.records == nil {
		r.records = map[string]*domain.IdempotencyRecord{}
	}
	k := scope + "|" + key
	if rec, ok := r.records[k]; ok {
		return rec, false, nil
	}
	r.records[k] = &domain.IdempotencyRecord{
		Scope: scope, IdemKey: key, RequestHash: reqHash, Status: "IN_PROGRESS", LockedUntil: time.Now().Add(lockTTL),
	}
	return nil, true, nil
}
func (r *memIdemRepo) Complete(_ context.Context, scope, key string, code int, body string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.records[scope+"|"+key]; ok {
		rec.Status = "COMPLETED"
		rec.ResponseCode = code
		rec.ResponseBody = body
	}
	return nil
}

type memAuthZRepo struct {
	mu          sync.Mutex
	primaryHits atomic.Int32
	states      map[string]*domain.MemberAuthZState
	err         error
}

func (r *memAuthZRepo) SetErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

func (r *memAuthZRepo) LoadMemberAuthZStatePrimary(_ context.Context, tid, uid string) (*domain.MemberAuthZState, error) {
	r.primaryHits.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	if st, ok := r.states[tid+":"+uid]; ok && st != nil {
		cp := *st
		cp.RoleIDs = append([]string(nil), st.RoleIDs...)
		cp.RoleNames = append([]string(nil), st.RoleNames...)
		cp.Permissions = append([]string(nil), st.Permissions...)
		return &cp, nil
	}
	return nil, nil
}
func (r *memAuthZRepo) LockMemberAuthZStatePrimary(ctx context.Context, tid, uid string, _ bool, _ string) (*domain.MemberAuthZState, error) {
	return r.LoadMemberAuthZStatePrimary(ctx, tid, uid)
}
func (r *memAuthZRepo) ListAuthZEpochsPrimary(_ context.Context) ([]domain.TenantEpochState, []domain.MemberEpochState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, nil, r.err
	}
	tSeen := map[string]domain.TenantEpochState{}
	members := make([]domain.MemberEpochState, 0, len(r.states))
	for _, st := range r.states {
		if st == nil {
			continue
		}
		tSeen[st.TenantID] = domain.TenantEpochState{
			TenantID:      st.TenantID,
			TenantVersion: st.TenantVersion,
			Status:        st.TenantStatus,
		}
		members = append(members, domain.MemberEpochState{
			MembershipID:  st.MembershipID,
			TenantID:      st.TenantID,
			UserID:        st.UserID,
			MemberVersion: st.MemberVersion,
			Status:        st.MembershipStatus,
		})
	}
	tenants := make([]domain.TenantEpochState, 0, len(tSeen))
	for _, t := range tSeen {
		tenants = append(tenants, t)
	}
	return tenants, members, nil
}
func (r *memAuthZRepo) BumpTenantAuthZVersion(_ context.Context, _ string) (int64, error) {
	return 2, nil
}
func (r *memAuthZRepo) AssignRole(_ context.Context, mid, rid, src, by string, exp *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, st := range r.states {
		if st != nil && st.MembershipID == mid {
			st.RoleIDs = append(st.RoleIDs, rid)
			if rid == "0193a802-0000-7000-8000-000000000001" {
				st.RoleNames = append(st.RoleNames, "customer_default")
				st.Permissions = append(st.Permissions,
					"ciam:profile:read", "ciam:profile:update", "ciam:session:manage",
					"ciam:mfa:manage", "ciam:contact:change", "ciam:kyc:submit", "ciam:account:close",
				)
			}
			st.MemberVersion++
		}
	}
	return nil
}

type memOTPSender struct {
	mu       sync.Mutex
	lastCode string
}

func (s *memOTPSender) SendOTP(_ context.Context, _, _, code, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCode = code
	return nil
}

type memUserV1Repo struct {
	mu    sync.Mutex
	users map[string]*domain.IAMUser
}

func (r *memUserV1Repo) GetByID(_ context.Context, id string) (*domain.IAMUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok {
		cp := *u
		return &cp, nil
	}
	return nil, nil
}
func (r *memUserV1Repo) GetByEmail(_ context.Context, email string) (*domain.IAMUser, error) {
	return r.GetByEmailBlindIdx(context.Background(), email)
}
func (r *memUserV1Repo) GetByEmailBlindIdx(_ context.Context, idx string) (*domain.IAMUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.users {
		if u.EmailBlindIdx == idx {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}
func (r *memUserV1Repo) GetByPhoneBlindIdx(_ context.Context, idx string) (*domain.IAMUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.users {
		if u.PhoneBlindIdx == idx {
			cp := *u
			return &cp, nil
		}
	}
	return nil, nil
}
func (r *memUserV1Repo) GetByUsername(_ context.Context, un string) (*domain.IAMUser, error) {
	return nil, nil
}
func (r *memUserV1Repo) GetByIDInTenant(_ context.Context, tid, id string) (*domain.IAMUser, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok && u.DefaultTenantID == tid {
		cp := *u
		return &cp, nil
	}
	return nil, nil
}
func (r *memUserV1Repo) List(_ context.Context, _ domain.UserFilter) ([]domain.IAMUser, int, error) {
	return nil, 0, nil
}
func (r *memUserV1Repo) Store(_ context.Context, u *domain.IAMUser) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *u
	r.users[u.ID] = &cp
	return nil
}
func (r *memUserV1Repo) Update(_ context.Context, u *domain.IAMUser) error {
	return r.Store(context.Background(), u)
}
func (r *memUserV1Repo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.users, id)
	return nil
}
func (r *memUserV1Repo) UpdateFailedAttempts(_ context.Context, id string, attempts int, locked *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok {
		u.FailedAttempts = attempts
		u.LockedUntil = locked
	}
	return nil
}
func (r *memUserV1Repo) UpdatePassword(_ context.Context, id, hash string, cool *time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok {
		u.PasswordHash = hash
		if cool != nil {
			u.CoolingOffUntil = cool
		}
	}
	return nil
}
func (r *memUserV1Repo) UpdateContact(_ context.Context, id, ch, enc, blind string, cool time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok {
		if ch == "phone" {
			u.PhoneEnc = enc
			u.PhoneBlindIdx = blind
		} else {
			u.EmailEnc = enc
			u.EmailBlindIdx = blind
		}
		u.CoolingOffUntil = &cool
	}
	return nil
}
func (r *memUserV1Repo) SetMFAEnabled(_ context.Context, id string, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u, ok := r.users[id]; ok {
		u.MFAEnabled = enabled
	}
	return nil
}

type memSessionV1Repo struct {
	mu       sync.Mutex
	sessions map[string]*domain.Session
	idx      map[string]string
}

func newMemSessionV1Repo() *memSessionV1Repo {
	return &memSessionV1Repo{sessions: map[string]*domain.Session{}, idx: map[string]string{}}
}
func (r *memSessionV1Repo) Create(_ context.Context, s *domain.Session) error {
	return r.CreateWithTokenIndex(context.Background(), s, s.AccessTokenHash, s.RefreshTokenHash, s.ExpiresAt, s.ExpiresAt)
}
func (r *memSessionV1Repo) CreateWithTokenIndex(_ context.Context, s *domain.Session, accH, refH string, _, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *s
	r.sessions[s.ID] = &cp
	if accH != "" {
		r.idx[accH] = "access:" + s.ID
	}
	if refH != "" {
		r.idx[refH] = "refresh:" + s.ID
	}
	return nil
}
func (r *memSessionV1Repo) GetByID(_ context.Context, id string) (*domain.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok && !s.IsRevoked {
		cp := *s
		return &cp, nil
	}
	return nil, nil
}
func (r *memSessionV1Repo) GetByIDPartitioned(ctx context.Context, id string, _ time.Time) (*domain.Session, error) {
	return r.GetByID(ctx, id)
}
func (r *memSessionV1Repo) GetByRefreshTokenHash(_ context.Context, _ string) (*domain.Session, error) {
	return nil, nil
}
func (r *memSessionV1Repo) LookupTokenIndex(_ context.Context, h string) (string, time.Time, string, time.Time, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.idx[h]
	if !ok {
		return "", time.Time{}, "", time.Time{}, false, nil
	}
	parts := strings.SplitN(v, ":", 2)
	s := r.sessions[parts[1]]
	return s.ID, s.CreatedAt, parts[0], s.ExpiresAt, true, nil
}
func (r *memSessionV1Repo) RotateSessionTokens(_ context.Context, id string, _ time.Time, _, newAcc, newRef string, _, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok {
		s.AccessTokenHash = newAcc
		s.RefreshTokenHash = newRef
		r.idx[newAcc] = "access:" + id
		r.idx[newRef] = "refresh:" + id
	}
	return nil
}
func (r *memSessionV1Repo) ListByUserID(_ context.Context, uid string) ([]domain.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Session
	for _, s := range r.sessions {
		if s.UserID == uid && !s.IsRevoked {
			out = append(out, *s)
		}
	}
	return out, nil
}
func (r *memSessionV1Repo) Revoke(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok {
		s.IsRevoked = true
	}
	return nil
}
func (r *memSessionV1Repo) RevokePartitioned(ctx context.Context, id string, _ time.Time) error {
	return r.Revoke(ctx, id)
}
func (r *memSessionV1Repo) RevokeFamily(_ context.Context, famID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.FamilyID == famID {
			s.IsRevoked = true
		}
	}
	return nil
}
func (r *memSessionV1Repo) RevokeAllByUserID(_ context.Context, uid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.UserID == uid {
			s.IsRevoked = true
		}
	}
	return nil
}
func (r *memSessionV1Repo) RevokeByUserInTenant(_ context.Context, tid, uid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.TenantID == tid && s.UserID == uid {
			s.IsRevoked = true
		}
	}
	return nil
}

func (r *memSessionV1Repo) HasRecentDevice(_ context.Context, uid, deviceID string, since time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, session := range r.sessions {
		if session.UserID == uid && session.DeviceID == deviceID && !session.CreatedAt.Before(since) {
			return true, nil
		}
	}
	return false, nil
}
func (r *memSessionV1Repo) RevokeOtherUserSessions(_ context.Context, uid, keep string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.UserID == uid && s.ID != keep {
			s.IsRevoked = true
		}
	}
	return nil
}

func TestFase1ExitGate_SEC_CON_DEG(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	kms, _ := security.NewLocalKMS("test-kms-master-secret")
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	phantomMgr, _ := security.NewPhantomJWTManager("kid-test", "")
	hasher := security.NewArgon2Hasher(security.Argon2Params{
		MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxConcurrency: 4,
	}, nil)
	blindKey := []byte("test-blind-key-32-bytes-long!!!!")

	userRepo := &memUserV1Repo{users: map[string]*domain.IAMUser{}}
	tenantRepo := newMemTenantRepo()
	sessRepo := newMemSessionV1Repo()
	credRepo := newMemCredRepo()
	outboxRepo := &memOutboxRepo{}
	idemRepo := &memIdemRepo{}
	authZRepo := &memAuthZRepo{states: map[string]*domain.MemberAuthZState{}}
	tenantRepo.authZRepo = authZRepo
	otpSender := &memOTPSender{}

	authZUC := NewAuthZUsecase(authZRepo, sessStore, authzCache, nil)
	uc := NewAuthV1Usecase(AuthV1Deps{
		SecCfg: config.SecurityConfig{
			DefaultTenantSlug:     "folksart_consumer",
			AccessTokenTTL:        15 * time.Minute,
			RefreshIdleTTL:        7 * 24 * time.Hour,
			RefreshAbsoluteTTL:    30 * 24 * time.Hour,
			RTRGraceWindow:        10 * time.Second,
			LimitedRevokeTTL:      3 * time.Minute,
			LimitedRevokeDailyMax: 3,
			CoolingOffDuration:    24 * time.Hour,
			MaxLoginFailures:      5,
			LockoutDuration:       15 * time.Minute,
		},
		UserRepo:       userRepo,
		TenantRepo:     tenantRepo,
		SessionRepo:    sessRepo,
		CredRepo:       credRepo,
		AuthZRepo:      authZRepo,
		OutboxRepo:     outboxRepo,
		IdemRepo:       idemRepo,
		UoW:            &memUoW{},
		SessionStore:   sessStore,
		OTPSender:      otpSender,
		Hasher:         hasher,
		OpaqueMgr:      opaqueMgr,
		KMS:            kms,
		BlindIndexKey:  blindKey,
		AuthZEvaluator: authZUC,
	})

	ctx := context.Background()

	// SEC-02 (Anti-Squatting): attacker registers victim email without OTP, then victim registers & verifies
	if err := uc.Register(ctx, domain.RegisterRequestInput{
		Name: "Attacker", Email: "alice@folksart.id", Password: "Str0ng!Password99",
		Channel: "email", DeviceID: "dev-evil", AcceptTOS: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := uc.Register(ctx, domain.RegisterRequestInput{
		Name: "Alice", Email: "alice@folksart.id", Password: "Str0ng!AlicePass99",
		Channel: "email", DeviceID: "dev-1", AcceptTOS: true,
	}); err != nil {
		t.Fatal(err)
	}
	otp1 := otpSender.lastCode
	regResp, err := uc.VerifyRegistration(ctx, domain.VerifyRegistrationInput{
		Contact: "alice@folksart.id", OTPCode: otp1, DeviceID: "dev-1", DeviceName: "Phone 1", IdempotencyKey: "idem-reg-1",
	})
	if err != nil || regResp.AccessToken == "" || !security.IsOpaqueAccessToken(regResp.AccessToken) {
		t.Fatalf("expected opaque access token on verify, got %+v err=%v", regResp, err)
	}

	// SEC-09: Verify zero plaintext OTP in outbox_events
	for _, ev := range outboxRepo.events {
		if strings.Contains(ev.PayloadJSON, otp1) || strings.Contains(strings.ToLower(ev.PayloadJSON), "otp") {
			t.Fatalf("SEC-09 violation: OTP leaked into outbox_events: %s", ev.PayloadJSON)
		}
	}

	// SEC-01 (Anti-Enumeration): registering already-verified email returns nil (202)
	if err := uc.Register(ctx, domain.RegisterRequestInput{
		Name: "Probe", Email: "alice@folksart.id", Password: "Str0ng!Password99",
		Channel: "email", DeviceID: "dev-probe", AcceptTOS: true,
	}); err != nil {
		t.Fatalf("SEC-01 anti-enumeration failed: %v", err)
	}
	if err := uc.ForgotPassword(ctx, "", "nobody@folksart.id", "1.1.1.1"); err != nil {
		t.Fatalf("SEC-01 forgot password anti-enumeration failed: %v", err)
	}

	// Log in on devices 2, 3, 4; 5th triggers 409 MAX_DEVICES_REACHED + limited_action_token
	for _, dev := range []string{"dev-2", "dev-3", "dev-4"} {
		if _, err := uc.Login(ctx, domain.LoginV1Input{
			Identifier: "alice@folksart.id", Password: "Str0ng!AlicePass99", DeviceID: dev,
		}); err != nil {
			t.Fatalf("login %s failed: %v", dev, err)
		}
	}
	_, err5 := uc.Login(ctx, domain.LoginV1Input{
		Identifier: "alice@folksart.id", Password: "Str0ng!AlicePass99", DeviceID: "dev-5",
	})
	appErr := errs.Resolve(err5)
	if appErr.StatusCode != 409 || appErr.Code != errs.CodeMaxDevicesReached {
		t.Fatalf("expected 409 MAX_DEVICES_REACHED, got %+v", appErr)
	}
	limData := appErr.Data.(map[string]any)
	if !security.IsLimitedRevokeToken(limData["limited_action_token"].(string)) {
		t.Fatalf("expected fat_v1_lim_ token in 409 payload")
	}

	// SEC-10: Limited token revoke cap (max 3/day)
	sessions, _ := uc.ListActiveSessions(ctx, regResp.User.ID, "")
	if err := uc.RevokeSession(ctx, regResp.User.ID, sessions[0].ID, true, nil); err != nil {
		t.Fatalf("expected first limited revoke to succeed: %v", err)
	}
	// Trigger cap by revoking remaining sessions with limited token until rate-limited
	for i := 1; i < len(sessions); i++ {
		_ = uc.RevokeSession(ctx, regResp.User.ID, sessions[i].ID, true, nil)
	}
	errCap := uc.RevokeSession(ctx, regResp.User.ID, "nonexistent", true, nil)
	if !errors.Is(errCap, errs.ErrRateLimited) {
		t.Fatalf("SEC-10 expected ErrRateLimited on 4th limited revoke, got %v", errCap)
	}

	// SEC-06 (Cooling-Off 24h): contact change activates 24h cooling-off and blocks ChangePassword + EnrollTOTP
	if err := uc.RequestContactChange(ctx, regResp.User.ID, "email", "alice.new@folksart.id", "Str0ng!AlicePass99", ""); err != nil {
		t.Fatalf("request contact change failed: %v", err)
	}
	if err := uc.VerifyContactChange(ctx, regResp.User.ID, "email", otpSender.lastCode); err != nil {
		t.Fatalf("verify contact change failed: %v", err)
	}
	if err := uc.ChangePassword(ctx, regResp.User.ID, regResp.SessionID, "Str0ng!AlicePass99", "Another!Str0ng2026", ""); !errors.Is(err, errs.ErrCoolingOffActive) {
		t.Fatalf("SEC-06 expected ErrCoolingOffActive on ChangePassword, got %v", err)
	}
	if _, _, err := uc.EnrollTOTP(ctx, regResp.User.ID, ""); !errors.Is(err, errs.ErrCoolingOffActive) {
		t.Fatalf("SEC-06 expected ErrCoolingOffActive on EnrollTOTP, got %v", err)
	}

	// SEC-04, DEG-02, DEG-05: Primary-on-Miss + cache hit + cross-tenant isolation
	tid := "0193a800-0000-7000-8000-000000000001"
	authZRepo.states[tid+":"+regResp.User.ID] = &domain.MemberAuthZState{
		MembershipID: "m-1", TenantID: tid, UserID: regResp.User.ID,
		MemberVersion: 2, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
		RoleNames: []string{"customer_default"}, Permissions: []string{"ciam:profile:read"},
	}
	mrAuthZ.FlushAll()
	authzCache.ClearL1()
	beforeHits := authZRepo.primaryHits.Load()
	allowed, err := authZUC.CheckPermission(ctx, domain.AuthZRequest{
		TenantID: tid, UserID: regResp.User.ID, Action: "ciam:profile:read", OwnerID: regResp.User.ID,
	})
	if err != nil || !allowed || authZRepo.primaryHits.Load() != beforeHits+1 {
		t.Fatalf("DEG-02/DEG-05 expected Primary-on-Miss load (+1 hit) and allow, allowed=%v delta=%d err=%v", allowed, authZRepo.primaryHits.Load()-beforeHits, err)
	}
	// Second check must hit cache without hitting MySQL Primary again
	allowed2, err2 := authZUC.CheckPermission(ctx, domain.AuthZRequest{
		TenantID: tid, UserID: regResp.User.ID, Action: "ciam:profile:read", OwnerID: regResp.User.ID,
	})
	if err2 != nil || !allowed2 || authZRepo.primaryHits.Load() != beforeHits+1 {
		t.Fatalf("expected cache hit on second CheckPermission, allowed=%v delta=%d err=%v", allowed2, authZRepo.primaryHits.Load()-beforeHits, err2)
	}
	// Cross-tenant access must be denied (SEC-04)
	crossAllowed, _ := authZUC.CheckPermission(ctx, domain.AuthZRequest{
		TenantID: "tenant-other", UserID: regResp.User.ID, Action: "ciam:profile:read",
	})
	if crossAllowed {
		t.Fatal("SEC-04 cross-tenant access must be denied")
	}

	// ADR-005 & SEC-08: Introspect issues Phantom JWT, and Tenant Kill-Switch revokes immediately
	if _, err := uc.Login(ctx, domain.LoginV1Input{
		Identifier: "alice.new@folksart.id", Password: "Str0ng!AlicePass99", DeviceID: "dev-fresh",
	}); !errors.Is(err, errs.ErrCoolingOffActive) {
		t.Fatalf("SEC-06 expected a new device to be blocked during cooling-off, got %v", err)
	}
	login2, err := uc.Login(ctx, domain.LoginV1Input{
		Identifier: "alice.new@folksart.id", Password: "Str0ng!AlicePass99", DeviceID: "dev-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	introspectUC := NewIntrospectUsecase(sessStore, sessRepo, userRepo, nil, opaqueMgr, phantomMgr, authZUC, func() bool { return false })
	introResp, err := introspectUC.Introspect(ctx, login2.AccessToken)
	if err != nil || !introResp.Active || introResp.PhantomJWT == "" {
		t.Fatalf("expected active introspection with Phantom JWT, got %+v err=%v", introResp, err)
	}
	if _, err := phantomMgr.Verify(introResp.PhantomJWT); err != nil {
		t.Fatalf("failed to verify Phantom EdDSA JWT: %v", err)
	}

	_ = sessStore.SetTenantRevoked(ctx, tid, "full_tenant", "incident-drill")
	revokedResp, err := introspectUC.Introspect(ctx, login2.AccessToken)
	if err != nil || revokedResp.Active {
		t.Fatalf("SEC-08 expected instant inactive response after tenant kill-switch, got %+v", revokedResp)
	}
}

func TestWorkforceOIDCSSO_ADR001_ADR006(t *testing.T) {
	mrSess := miniredis.RunT(t)
	cli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	t.Cleanup(func() { _ = cli.Close() })
	sessStore := redis.NewSessionStore(cli)

	tenantRepo := newMemTenantRepo()
	authZRepo := &memAuthZRepo{states: map[string]*domain.MemberAuthZState{}}
	tenantRepo.authZRepo = authZRepo
	authZUC := NewAuthZUsecase(authZRepo, sessStore, nil, nil)
	tid := "0193a800-0000-7000-8000-000000000001"
	_ = tenantRepo.UpsertIDPConfig(context.Background(), &domain.TenantIDPConfig{
		ID: "idp-1", TenantID: tid, ProviderAlias: "okta", Protocol: "oidc",
		IssuerURL: "https://idp.example.test", JWKSUri: "https://idp.example.test/jwks", ClientID: "folksart-admin", IsActive: true,
	})

	userRepo := &memUserV1Repo{users: map[string]*domain.IAMUser{}}
	kms, _ := security.NewLocalKMS("test-kms-master-secret")
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	ssoUC := NewSSOUsecase(
		config.SecurityConfig{DefaultTenantSlug: "folksart_consumer", AccessTokenTTL: 15 * time.Minute},
		tenantRepo, userRepo, newMemSessionV1Repo(), authZRepo, &memUoW{},
		sessStore, testOIDCClient{OIDCClient: clients.NewOIDCClient(nil), email: "bob@artech.id"}, opaqueMgr, kms, []byte("test-blind-key-32-bytes-long!!!!"), authZUC,
	)

	authURL, err := ssoUC.Authorize(context.Background(), "folksart_consumer", "okta", "https://admin.folksart.id/cb", "")
	if err != nil || !strings.Contains(authURL.URL, "code_challenge_method=S256") {
		t.Fatalf("expected PKCE authorize URL, got %+v err=%v", authURL, err)
	}
	tok, err := ssoUC.Callback(context.Background(), "folksart_consumer", "okta", authURL.State, "auth-code-1", "", "web-1", "10.0.0.1")
	if err != nil || tok.User == nil || tok.User.UserType != "workforce" || tok.User.PasswordHash != "" {
		t.Fatalf("ADR-001 expected workforce account without password hash, got %+v err=%v", tok, err)
	}
}

type testOIDCClient struct {
	*clients.OIDCClient
	email string
}

func (c testOIDCClient) ExchangeAndVerify(_ context.Context, _ *domain.TenantIDPConfig, _, _, _, nonce string) (*domain.OIDCUserInfo, error) {
	if nonce == "" {
		return nil, errors.New("missing OIDC nonce")
	}
	return &domain.OIDCUserInfo{Subject: "test-subject", Email: c.email, EmailVerified: true}, nil
}
