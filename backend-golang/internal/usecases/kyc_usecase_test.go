package usecases

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

type memKYCRepo struct {
	mu            sync.Mutex
	verifications map[string]*domain.KYCVerification
	documents     map[string][]domain.KYCDocument
	userStatus    map[string]string
}

func newMemKYCRepo() *memKYCRepo {
	return &memKYCRepo{
		verifications: map[string]*domain.KYCVerification{},
		documents:     map[string][]domain.KYCDocument{},
		userStatus:    map[string]string{},
	}
}

func (m *memKYCRepo) GetLatestByTenantUser(_ context.Context, tenantID, userID string) (*domain.KYCVerification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var latest *domain.KYCVerification
	for _, v := range m.verifications {
		if v.TenantID == tenantID && v.UserID == userID {
			if latest == nil || !v.SubmittedAt.Before(latest.SubmittedAt) {
				cp := *v
				latest = &cp
			}
		}
	}
	if latest == nil {
		return nil, nil
	}
	latest.Documents = append([]domain.KYCDocument(nil), m.documents[latest.ID]...)
	return latest, nil
}

func (m *memKYCRepo) StoreVerification(_ context.Context, kyc *domain.KYCVerification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *kyc
	m.verifications[kyc.ID] = &cp
	return nil
}

func (m *memKYCRepo) UpdateVerificationStatusConditional(
	_ context.Context,
	tenantID, verificationID, expectedStatus, newStatus, reviewerID, note string,
	reviewedAt time.Time,
) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifications[verificationID]
	if !ok || v.TenantID != tenantID || v.Status != expectedStatus {
		return false, nil
	}
	v.Status = newStatus
	rev := reviewerID
	noteCopy := note
	rt := reviewedAt
	v.ReviewerID = &rev
	v.ReviewerNote = &noteCopy
	v.ReviewedAt = &rt
	return true, nil
}

func (m *memKYCRepo) StoreDocument(_ context.Context, doc *domain.KYCDocument) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.documents[doc.VerificationID] = append(m.documents[doc.VerificationID], *doc)
	return nil
}

func (m *memKYCRepo) ListDocumentsByVerificationID(_ context.Context, verificationID string) ([]domain.KYCDocument, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]domain.KYCDocument(nil), m.documents[verificationID]...), nil
}

func (m *memKYCRepo) UpdateUserKYCStatus(_ context.Context, userID, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userStatus[userID] = status
	return nil
}

func (m *memKYCRepo) UpsertVerificationIdentity(_ context.Context, tenantID, verificationID, nikBlindIdx, identityEnc, dekRef string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifications[verificationID]
	if !ok || v.TenantID != tenantID || v.Status != "Pending" {
		return errs.ErrConflict
	}
	v.NIKBlindIdx = nikBlindIdx
	v.IdentityDataEnc = identityEnc
	v.IdentityDEKKMSRef = dekRef
	return nil
}

func (m *memKYCRepo) ExistsActiveNIKForOtherUser(_ context.Context, tenantID, nikBlindIdx, excludeUserID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.verifications {
		if v.TenantID == tenantID && v.NIKBlindIdx == nikBlindIdx && v.UserID != excludeUserID &&
			(v.Status == "Pending" || v.Status == "Verified") {
			return true, nil
		}
	}
	return false, nil
}

func (m *memKYCRepo) ListVerificationsByTenant(_ context.Context, tenantID, status string, limit, offset int) ([]domain.KYCVerification, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var matched []domain.KYCVerification
	for _, v := range m.verifications {
		if v.TenantID != tenantID {
			continue
		}
		if status != "" && v.Status != status {
			continue
		}
		cp := *v
		cp.Documents = append([]domain.KYCDocument(nil), m.documents[cp.ID]...)
		matched = append(matched, cp)
	}
	total := len(matched)
	if offset >= len(matched) {
		return []domain.KYCVerification{}, total, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	return matched[offset:end], total, nil
}

func setupKYCTestUsecase() (domain.KYCUsecase, *memKYCRepo, *mockRoleAuthZRepo, *mockRoleRepo, *mockUserRepo) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-cust":   {ID: "usr-cust", TenantID: "ten-1", Name: "Alice", KYCStatus: "Pending"},
			"usr-other":  {ID: "usr-other", TenantID: "ten-2", Name: "Bob", KYCStatus: "Pending"},
			"officer-1":  {ID: "officer-1", TenantID: "ten-1", Name: "KYC Officer", KYCStatus: "Verified"},
		},
	}
	kycRepo := newMemKYCRepo()
	roleRepo := &mockRoleRepo{
		roles: map[string]*domain.Role{},
		memberships: map[string]testMembership{
			"mem-cust":    {id: "mem-cust", tenantID: "ten-1", userID: "usr-cust"},
			"mem-officer": {id: "mem-officer", tenantID: "ten-1", userID: "officer-1"},
			"mem-other":   {id: "mem-other", tenantID: "ten-2", userID: "usr-other"},
		},
		userRoles: map[string]string{},
	}
	authZRepo := &mockRoleAuthZRepo{
		states: map[string]*domain.MemberAuthZState{
			"ten-1:usr-cust": {
				MembershipID: "mem-cust", TenantID: "ten-1", UserID: "usr-cust",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:kyc:submit", "ciam:profile:read"},
			},
			"ten-1:officer-1": {
				MembershipID: "mem-officer", TenantID: "ten-1", UserID: "officer-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_l1"},
			},
			"ten-2:usr-other": {
				MembershipID: "mem-other", TenantID: "ten-2", UserID: "usr-other",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_l1"},
			},
		},
	}
	authZUC := NewAuthZUsecase(authZRepo, nil, nil, nil)
	uc := NewKYCUsecaseWithDeps(KYCUsecaseDeps{
		KYCRepo:   kycRepo,
		UserRepo:  userRepo,
		RoleRepo:  roleRepo,
		AuthZRepo: authZRepo,
		AuthZ:     authZUC,
		IdemRepo:  &memIdemRepo{},
		UoW:       &mockUnitOfWork{},
	})
	return uc, kycRepo, authZRepo, roleRepo, userRepo
}

func validKYCDocs() []domain.KYCDocument {
	return []domain.KYCDocument{{
		DocType:    "ktp",
		S3Key:      "../../../etc/passwd",
		FileName:   "ktp_front.jpg",
		MimeType:   "image/jpeg",
		FileSize:   204800,
		SHA256Hash: strings.Repeat("ab", 32),
	}}
}

func TestKYCUsecaseSubmitGetReviewAndGuards(t *testing.T) {
	uc, kycRepo, authZRepo, _, _ := setupKYCTestUsecase()
	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	officerCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1"})
	otherTenantOfficer := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-2", UserID: "usr-other"})

	// 1. Cross-user submit rejected 403
	if _, err := uc.SubmitKYC(officerCtx, "usr-cust", "idem-1", validKYCDocs()); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 on cross-user KYC submit, got %v", err)
	}

	// 2. Reject invalid fileName traversal / bad SHA-256 / invalid docType
	badDocs := validKYCDocs()
	badDocs[0].FileName = "../secret.jpg"
	if _, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-bad", badDocs); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected 400 validation error on path traversal filename, got %v", err)
	}
	badSHA := validKYCDocs()
	badSHA[0].SHA256Hash = "not-sha256"
	if _, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-sha", badSHA); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected 400 validation error on invalid sha256, got %v", err)
	}

	// 3. Valid submit succeeds with server-derived metadata S3Key & Idempotency replay
	status, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-sub-1", validKYCDocs())
	if err != nil || status == nil || status.Status != "Pending" || len(status.Documents) != 1 {
		t.Fatalf("unexpected submit error: status=%+v err=%v", status, err)
	}
	if !strings.HasPrefix(status.Documents[0].S3Key, "metadata-only/ten-1/") {
		t.Fatalf("expected server-derived metadata-only s3Key ignoring client traversal, got %q", status.Documents[0].S3Key)
	}
	if status.Documents[0].DocType != "KTP" {
		t.Fatalf("expected normalized DocType KTP, got %q", status.Documents[0].DocType)
	}

	replay, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-sub-1", validKYCDocs())
	if err != nil || replay.VerificationID != status.VerificationID {
		t.Fatalf("expected idempotent replay returning verification %s, got %+v err=%v", status.VerificationID, replay, err)
	}
	diffDocs := validKYCDocs()
	diffDocs[0].FileName = "ktp_back.jpg"
	if _, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-sub-1", diffDocs); !errors.Is(err, errs.ErrUnprocessableEntity) {
		t.Fatalf("expected 422 on idempotency payload mismatch, got %v", err)
	}
	if _, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-sub-2", validKYCDocs()); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected 409 conflict while KYC is Pending, got %v", err)
	}

	// 4. Read guards: customer reads own; same-tenant officer reads; cross-tenant officer gets 404
	if got, err := uc.GetKYCStatus(custCtx, "usr-cust"); err != nil || got.Status != "Pending" {
		t.Fatalf("customer own GetKYCStatus failed: %v", err)
	}
	if got, err := uc.GetKYCStatus(officerCtx, "usr-cust"); err != nil || got.Status != "Pending" {
		t.Fatalf("same-tenant officer GetKYCStatus failed: %v", err)
	}
	if _, err := uc.GetKYCStatus(otherTenantOfficer, "usr-cust"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 cross-tenant GetKYCStatus, got %v", err)
	}

	// 5. IssueUploadToken remains fail-closed 403 in Fase 1 (no arbitrary upload URL)
	if _, err := uc.IssueUploadToken(custCtx, "usr-cust"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected IssueUploadToken fail-closed 403 in Fase 1, got %v", err)
	}

	// 6. Self-review forbidden even with permission; cross-tenant review 404; invalid status 400
	authZRepo.states["ten-1:usr-cust"].Permissions = append(authZRepo.states["ten-1:usr-cust"].Permissions, "kyc:verification:decide_l1")
	if _, err := uc.ReviewKYC(custCtx, "usr-cust", "rev-self", "Verified", "self"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected 403 self-review block, got %v", err)
	}
	if _, err := uc.ReviewKYC(otherTenantOfficer, "usr-cust", "rev-xt", "Verified", "cross"); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected 404 cross-tenant review rejection, got %v", err)
	}
	if _, err := uc.ReviewKYC(officerCtx, "usr-cust", "rev-inv", "Rejected_Infected", "bad"); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected 400 invalid review status, got %v", err)
	}

	// 7. Primary outage fails closed 503
	authZRepo.err = errors.New("primary db unavailable")
	if _, err := uc.ReviewKYC(officerCtx, "usr-cust", "rev-down", "Verified", "ok"); !errors.Is(err, errs.ErrServiceUnavailable) {
		t.Fatalf("expected 503 fail-closed on Primary error, got %v", err)
	}
	authZRepo.err = nil

	// 8. Valid review succeeds, attributes ReviewedBy strictly to actor, and rejects double review (409)
	reviewed, err := uc.ReviewKYC(officerCtx, "usr-cust", "rev-1", "Verified", "KTP valid")
	if err != nil || reviewed.Status != "Verified" || reviewed.ReviewedBy == nil || *reviewed.ReviewedBy != "officer-1" {
		t.Fatalf("unexpected review result: %+v err=%v", reviewed, err)
	}
	if kycRepo.userStatus["usr-cust"] != "Verified" {
		t.Fatalf("expected iam_users kyc_status synchronized to Verified")
	}
	if _, err := uc.ReviewKYC(officerCtx, "usr-cust", "rev-2", "Failed", "second attempt"); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected 409 conflict on double review, got %v", err)
	}
}

func TestKYCUsecaseHighRiskBlocksL1Review(t *testing.T) {
	uc, kycRepo, _, _, _ := setupKYCTestUsecase()
	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	officerCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1"})

	res, err := uc.SubmitKYC(custCtx, "usr-cust", "idem-hr", validKYCDocs())
	if err != nil {
		t.Fatal(err)
	}
	kycRepo.mu.Lock()
	kycRepo.verifications[res.VerificationID].IsHighRisk = true
	kycRepo.mu.Unlock()

	if _, err := uc.ReviewKYC(officerCtx, "usr-cust", "rev-hr", "Verified", "high risk"); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected 409 fail-closed on high-risk KYC L1 review, got %v", err)
	}
}
