package usecases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type kycRecordingCredRepo struct {
	*memCredRepo
	consents []domain.UserConsent
}

func (r *kycRecordingCredRepo) RecordConsents(_ context.Context, cs []domain.UserConsent) error {
	r.consents = append(r.consents, cs...)
	return nil
}

func TestKYCIdentityBiodataExtendedDocsAndQueue(t *testing.T) {
	store, err := clients.NewLocalObjectStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kms, err := security.NewLocalKMS("test-kyc-identity-master-key")
	if err != nil {
		t.Fatal(err)
	}
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-cust":  {ID: "usr-cust", TenantID: "ten-1", Name: "Alice", KYCStatus: "Pending"},
			"usr-cust2": {ID: "usr-cust2", TenantID: "ten-1", Name: "Bob", KYCStatus: "Pending"},
			"officer-1": {ID: "officer-1", TenantID: "ten-1", Name: "Officer", KYCStatus: "Verified"},
		},
	}
	kycRepo := &memKYCTransferRepo{memKYCRepo: newMemKYCRepo()}
	roleRepo := &mockRoleRepo{
		roles: map[string]*domain.Role{},
		memberships: map[string]testMembership{
			"mem-cust":    {id: "mem-cust", tenantID: "ten-1", userID: "usr-cust"},
			"mem-cust2":   {id: "mem-cust2", tenantID: "ten-1", userID: "usr-cust2"},
			"mem-officer": {id: "mem-officer", tenantID: "ten-1", userID: "officer-1"},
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
			"ten-1:usr-cust2": {
				MembershipID: "mem-cust2", TenantID: "ten-1", UserID: "usr-cust2",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"ciam:kyc:submit", "ciam:profile:read"},
			},
			"ten-1:officer-1": {
				MembershipID: "mem-officer", TenantID: "ten-1", UserID: "officer-1",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_l1"},
			},
		},
	}
	credRepo := &kycRecordingCredRepo{memCredRepo: newMemCredRepo()}
	auditRepo := &mockAuditRepo{}
	baseUC := NewKYCUsecaseWithDeps(KYCUsecaseDeps{
		KYCRepo:       kycRepo,
		DocRepo:       kycRepo,
		IdentityRepo:  kycRepo,
		UserRepo:      userRepo,
		RoleRepo:      roleRepo,
		AuthZRepo:     authZRepo,
		AuthZ:         NewAuthZUsecase(authZRepo, nil, nil, nil),
		IdemRepo:      &memIdemRepo{},
		CredRepo:      credRepo,
		UoW:           &mockUnitOfWork{},
		Storage:       store,
		Scanner:       clients.NewAVScanner(""),
		KMS:           kms,
		AuditRepo:     auditRepo,
		SigningKey:    []byte("test-signing-key-32-bytes-minimum!!"),
		BlindIndexKey: []byte("test-blind-index-key-32-bytes-min!!"),
	})
	profileUC := baseUC.(domain.KYCProfileAndQueueUsecase)
	transferUC := baseUC.(domain.KYCTransferUsecase)

	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	cust2Ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust2"})
	officerCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1"})

	validProfile := domain.KYCIdentityProfile{
		NIK:        "3171-0123-4567-8901",
		FullName:   "Alice Nusantara",
		BirthPlace: "Jakarta",
		BirthDate:  "1996-08-17",
		Address:    "Jl. Sudirman No. 1, Jakarta",
		Gender:     "f",
		NPWP:       "01.234.567.8-901.000",
		Occupation: "Product Engineer",
	}

	// Reject without KYC consent
	if _, err := profileUC.UpsertKYCIdentity(custCtx, "usr-cust", "k-noconsent", validProfile, false, "2026-12", "203.0.113.10"); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected ErrValidation without consent, got %v", err)
	}
	// Reject invalid NIK
	badNIK := validProfile
	badNIK.NIK = "3171-abc-123"
	if _, err := profileUC.UpsertKYCIdentity(custCtx, "usr-cust", "k-badnik", badNIK, true, "2026-12", "203.0.113.10"); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected ErrValidation for non-digit/short NIK, got %v", err)
	}
	// Reject future birthDate
	futureDOB := validProfile
	futureDOB.BirthDate = "2099-01-01"
	if _, err := profileUC.UpsertKYCIdentity(custCtx, "usr-cust", "k-futdob", futureDOB, true, "2026-12", "203.0.113.10"); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected ErrValidation for future birthDate, got %v", err)
	}
	// Anti-IDOR self-only
	if _, err := profileUC.UpsertKYCIdentity(cust2Ctx, "usr-cust", "k-idor", validProfile, true, "2026-12", "203.0.113.10"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-user upsert, got %v", err)
	}

	// Valid upsert + KYC consent + encrypted PII + zero plaintext NIK in audit logs
	res, err := profileUC.UpsertKYCIdentity(custCtx, "usr-cust", "k-valid-1", validProfile, true, "2026-12", "203.0.113.10")
	if err != nil {
		t.Fatalf("UpsertKYCIdentity failed: %v", err)
	}
	if !res.HasIdentity || res.Identity == nil || res.Identity.NIK != "3171012345678901" || res.Identity.Gender != "F" || res.Identity.NPWP != "012345678901000" {
		t.Fatalf("unexpected normalized KYC identity: %+v", res.Identity)
	}
	if len(credRepo.consents) != 1 || credRepo.consents[0].PolicyType != "kyc" || credRepo.consents[0].IPAddress != "203.0.113.10" {
		t.Fatalf("expected kyc consent recorded, got %+v", credRepo.consents)
	}
	if len(auditRepo.storedLogs) != 1 || strings.Contains(auditRepo.storedLogs[0].RedactedPayload, "3171012345678901") {
		t.Fatalf("audit log missing or leaked plaintext NIK: %+v", auditRepo.storedLogs)
	}

	// Duplicate active NIK by another user -> ErrConflict
	if _, err := profileUC.UpsertKYCIdentity(cust2Ctx, "usr-cust2", "k-dup", validProfile, true, "2026-12", "203.0.113.10"); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate active NIK, got %v", err)
	}

	// Decrypted status read back via GetKYCStatus
	statusResp, err := baseUC.GetKYCStatus(custCtx, "usr-cust")
	if err != nil || !statusResp.HasIdentity || statusResp.Identity == nil || statusResp.Identity.FullName != "Alice Nusantara" {
		t.Fatalf("GetKYCStatus decrypted identity mismatch: %+v err=%v", statusResp, err)
	}

	// Extended docTypes (NPWP, SELFIE_WITH_KTP) accepted and unsupported rejected
	pdfData := append([]byte("%PDF-1.7 "), []byte("npwp-content")...)
	pdfHash := sha256.Sum256(pdfData)
	for _, docType := range []string{"NPWP", "SELFIE_WITH_KTP"} {
		up, err := transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
			DocType:    docType,
			FileName:   strings.ToLower(docType) + ".pdf",
			MimeType:   "application/pdf",
			FileSize:   int64(len(pdfData)),
			SHA256Hash: hex.EncodeToString(pdfHash[:]),
		})
		if err != nil || up.DocumentID == "" {
			t.Fatalf("expected %s docType upload URL, got %v", docType, err)
		}
	}
	if _, err := transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
		DocType:    "CRYPTO_ID",
		FileName:   "bad.pdf",
		MimeType:   "application/pdf",
		FileSize:   int64(len(pdfData)),
		SHA256Hash: hex.EncodeToString(pdfHash[:]),
	}); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected ErrValidation for unsupported docType, got %v", err)
	}

	// Reviewer Queue RBAC & non-decrypted listing
	if _, _, err := profileUC.ListVerifications(custCtx, "Pending", 1, 20); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when customer lists KYC queue, got %v", err)
	}
	items, total, err := profileUC.ListVerifications(officerCtx, "Pending", 1, 10)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("ListVerifications failed: len=%d total=%d err=%v", len(items), total, err)
	}
	if !items[0].HasIdentity || items[0].Identity != nil {
		t.Fatalf("queue listing should expose hasIdentity=true without bulk decrypting PII: %+v", items[0])
	}
}
