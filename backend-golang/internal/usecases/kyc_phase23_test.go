package usecases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type memKYCTransferRepo struct {
	*memKYCRepo
}

func (m *memKYCTransferRepo) GetDocumentByID(_ context.Context, docID string) (*domain.KYCDocument, *domain.KYCVerification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for verID, docs := range m.documents {
		for _, d := range docs {
			if d.ID == docID {
				cpDoc := d
				v := m.verifications[verID]
				if v == nil {
					return &cpDoc, nil, nil
				}
				cpVer := *v
				return &cpDoc, &cpVer, nil
			}
		}
	}
	return nil, nil, nil
}

func (m *memKYCTransferRepo) UpdateDocumentStage(_ context.Context, docID, stage, s3Key, dekRef string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for verID, docs := range m.documents {
		for i := range docs {
			if docs[i].ID == docID {
				docs[i].BucketStage = stage
				if s3Key != "" {
					docs[i].S3Key = s3Key
				}
				if dekRef != "" {
					docs[i].DEKKMSRef = dekRef
				}
				m.documents[verID] = docs
				return nil
			}
		}
	}
	return errs.ErrNotFound
}

func (m *memKYCTransferRepo) MarkVerificationHighRisk(_ context.Context, tenantID, verificationID, reviewerID, note string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifications[verificationID]
	if !ok || v.TenantID != tenantID || v.Status != "Pending" {
		return false, nil
	}
	v.IsHighRisk = true
	rev := reviewerID
	n := note
	v.ReviewerID = &rev
	v.ReviewerNote = &n
	return true, nil
}

func (m *memKYCTransferRepo) ApproveHighRiskByChecker(_ context.Context, tenantID, verificationID, checkerID, newStatus, note string, reviewedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.verifications[verificationID]
	if !ok || v.TenantID != tenantID || v.Status != "Pending" || !v.IsHighRisk || v.CheckerID != nil {
		return false, nil
	}
	if v.ReviewerID != nil && *v.ReviewerID == checkerID {
		return false, nil
	}
	v.Status = newStatus
	chk := checkerID
	n := note
	rt := reviewedAt
	v.CheckerID = &chk
	v.ReviewerNote = &n
	v.ReviewedAt = &rt
	return true, nil
}

type memNotifRepoP2 struct {
	mu    sync.Mutex
	items []domain.Notification
}

func (m *memNotifRepoP2) ListRules(context.Context, string) ([]domain.NotificationRule, error) {
	return nil, nil
}
func (m *memNotifRepoP2) StoreRule(context.Context, *domain.NotificationRule) error { return nil }
func (m *memNotifRepoP2) ListNotificationsByUserID(_ context.Context, _, userID string) ([]domain.Notification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.Notification
	for _, n := range m.items {
		if n.UserID == userID {
			out = append(out, n)
		}
	}
	return out, nil
}
func (m *memNotifRepoP2) StoreNotification(_ context.Context, notif *domain.Notification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = append(m.items, *notif)
	return nil
}
func (m *memNotifRepoP2) MarkAsRead(context.Context, string, string, string) error { return nil }

func setupKYCPhase23(t *testing.T) (domain.KYCTransferUsecase, domain.KYCUsecase, *memKYCTransferRepo, *memNotifRepoP2, *mockAuditRepo) {
	t.Helper()
	store, err := clients.NewLocalObjectStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scanner := clients.NewAVScanner("")
	kms, err := security.NewLocalKMS("test-kyc-master-secret")
	if err != nil {
		t.Fatal(err)
	}
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-cust":  {ID: "usr-cust", TenantID: "ten-1", Name: "Alice", KYCStatus: "Pending"},
			"officer-1": {ID: "officer-1", TenantID: "ten-1", Name: "Officer L1", KYCStatus: "Verified"},
			"checker-2": {ID: "checker-2", TenantID: "ten-1", Name: "Checker L2", KYCStatus: "Verified"},
		},
	}
	kycRepo := &memKYCTransferRepo{memKYCRepo: newMemKYCRepo()}
	roleRepo := &mockRoleRepo{
		roles: map[string]*domain.Role{},
		memberships: map[string]testMembership{
			"mem-cust":    {id: "mem-cust", tenantID: "ten-1", userID: "usr-cust"},
			"mem-officer": {id: "mem-officer", tenantID: "ten-1", userID: "officer-1"},
			"mem-checker": {id: "mem-checker", tenantID: "ten-1", userID: "checker-2"},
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
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_l1", "kyc:verification:decide_checker", "kyc:document:download"},
			},
			"ten-1:checker-2": {
				MembershipID: "mem-checker", TenantID: "ten-1", UserID: "checker-2",
				MemberVersion: 1, TenantVersion: 1, TenantStatus: "active", MembershipStatus: "active",
				Permissions: []string{"kyc:verification:read", "kyc:verification:decide_checker", "kyc:document:download"},
			},
		},
	}
	notifRepo := &memNotifRepoP2{}
	auditRepo := &mockAuditRepo{}
	baseUC := NewKYCUsecaseWithDeps(KYCUsecaseDeps{
		KYCRepo:    kycRepo,
		DocRepo:    kycRepo,
		UserRepo:   userRepo,
		RoleRepo:   roleRepo,
		AuthZRepo:  authZRepo,
		AuthZ:      NewAuthZUsecase(authZRepo, nil, nil, nil),
		IdemRepo:   &memIdemRepo{},
		UoW:        &mockUnitOfWork{},
		Storage:    store,
		Scanner:    scanner,
		KMS:        kms,
		AuditRepo:  auditRepo,
		NotifRepo:  notifRepo,
		SigningKey: []byte("test-signing-key-32-bytes-minimum!!"),
	})
	return baseUC.(domain.KYCTransferUsecase), baseUC, kycRepo, notifRepo, auditRepo
}

func TestKYCPhase2CleanUploadEncryptAndSignedDownload(t *testing.T) {
	transferUC, baseUC, _, _, auditRepo := setupKYCPhase23(t)
	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	officerCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1"})

	pngData := append([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, []byte("clean-ktp-image-bytes")...)
	sum := sha256.Sum256(pngData)
	sumHex := hex.EncodeToString(sum[:])

	upResp, err := transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
		DocType:    "ktp",
		FileName:   "ktp.png",
		MimeType:   "image/png",
		FileSize:   int64(len(pngData)),
		SHA256Hash: sumHex,
	})
	if err != nil || upResp.UploadToken == "" || upResp.DocumentID == "" {
		t.Fatalf("expected upload url issued, got resp=%+v err=%v", upResp, err)
	}

	if _, err := baseUC.ReviewKYC(officerCtx, "usr-cust", "", "Verified", ""); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected pending upload to block review, got %v", err)
	}
	firstDocumentID := upResp.DocumentID

	// Mismatched hash rejected
	if _, err := transferUC.UploadAndScanQuarantine(custCtx, upResp.UploadToken, append([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, []byte("tampered")...)); !errors.Is(err, errs.ErrValidation) {
		t.Fatalf("expected validation error on hash mismatch, got %v", err)
	}

	// Re-issue token & upload clean PNG -> AV clean -> KMS encrypt -> clean bucket
	upResp, err = transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
		DocType: "ktp", FileName: "ktp.png", MimeType: "image/png", FileSize: int64(len(pngData)), SHA256Hash: sumHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	if upResp.DocumentID != firstDocumentID {
		t.Fatal("retry created another quarantine record")
	}
	scanRes, err := transferUC.UploadAndScanQuarantine(custCtx, upResp.UploadToken, pngData)
	if err != nil || scanRes.ScanStatus != "clean" || scanRes.BucketStage != "clean" {
		t.Fatalf("expected clean encrypted doc, got %+v err=%v", scanRes, err)
	}

	// Signed 60s download returns original decrypted plaintext & writes PII audit
	dlResp, err := transferUC.RequestDownloadURL(officerCtx, upResp.DocumentID)
	if err != nil || dlResp.DownloadURL == "" {
		t.Fatalf("expected download url, got %+v err=%v", dlResp, err)
	}
	dlParsed, _ := url.Parse(dlResp.DownloadURL)
	dlToken := dlParsed.Query().Get("token")
	rawOut, fileName, mimeType, err := transferUC.DownloadCleanDocument(context.Background(), upResp.DocumentID, dlToken)
	if err != nil || !bytes.Equal(rawOut, pngData) || mimeType != "image/png" || fileName != "ktp.png" {
		t.Fatalf("expected decrypted PNG bytes, got len=%d mime=%s name=%s err=%v", len(rawOut), mimeType, fileName, err)
	}
	foundPIIAudit := false
	for _, log := range auditRepo.storedLogs {
		if strings.Contains(log.Action, "download") {
			foundPIIAudit = true
		}
	}
	if !foundPIIAudit {
		t.Fatalf("expected PII audit log on KYC document download")
	}
}

func TestKYCPhase2EICARInfectedAndPhase3SecondChecker(t *testing.T) {
	transferUC, kycUC, kycRepo, notifRepo, _ := setupKYCPhase23(t)
	custCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "usr-cust"})
	officerCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1"})

	// Invalid magic bytes quarantined -> rejected as infected (InvalidMagicBytes) with deleted object
	badBytes := []byte("NOT-A-VALID-IMAGE-MAGIC")
	badSum := sha256.Sum256(badBytes)
	uBad, _ := transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
		DocType: "ktp", FileName: "fake.png", MimeType: "image/png", FileSize: int64(len(badBytes)), SHA256Hash: hex.EncodeToString(badSum[:]),
	})
	badRes, err := transferUC.UploadAndScanQuarantine(custCtx, uBad.UploadToken, badBytes)
	if err != nil || badRes.ScanStatus != "infected" || badRes.Threat != "InvalidMagicBytes" || badRes.KYCStatus != "Rejected_Infected" || badRes.BucketStage != "deleted" {
		t.Fatalf("expected invalid magic bytes Rejected_Infected, got %+v err=%v", badRes, err)
	}
	// Reset Pending for next EICAR test
	_, _ = kycUC.SubmitKYC(custCtx, "usr-cust", "idem-valid-magic", validKYCDocs())

	// EICAR prefixed with PDF header triggers ClamAV local EICAR fixture -> Rejected_Infected + notification
	eicar := []byte("%PDF-1.4\n" + `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	eicarSum := sha256.Sum256(eicar)
	uEicar, err := transferUC.RequestUploadURL(custCtx, "usr-cust", domain.KYCDocument{
		DocType: "ktp", FileName: "infected.pdf", MimeType: "application/pdf", FileSize: int64(len(eicar)), SHA256Hash: hex.EncodeToString(eicarSum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	scanRes, err := transferUC.UploadAndScanQuarantine(custCtx, uEicar.UploadToken, eicar)
	if err != nil || scanRes.ScanStatus != "infected" || scanRes.KYCStatus != "Rejected_Infected" || scanRes.BucketStage != "deleted" {
		t.Fatalf("expected Rejected_Infected on EICAR, got %+v err=%v", scanRes, err)
	}
	if len(notifRepo.items) == 0 {
		t.Fatalf("expected notification alerting user of infected KYC upload")
	}

	// Re-submit valid Pending verification for Fase 3 high-risk escalate + 2nd checker flow
	_, err = kycUC.SubmitKYC(custCtx, "usr-cust", "idem-valid-resub", validKYCDocs())
	if err != nil {
		t.Fatalf("resubmit clean kyc failed: %v", err)
	}
	esc, err := transferUC.EscalateHighRisk(officerCtx, "usr-cust", "PEP score above threshold")
	if err != nil || esc.Status != "Pending" || !esc.IsHighRisk {
		t.Fatalf("expected Pending+IsHighRisk status, got %+v err=%v", esc, err)
	}

	// SOD-02: L1 officer cannot be 2nd checker
	freshMFA := time.Now().UTC().Add(-1 * time.Minute)
	officerFresh := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "officer-1", MFAVerifiedAt: &freshMFA})
	if _, err := transferUC.CheckHighRiskKYC(officerFresh, "usr-cust", "chk-same", "Verified", "self"); !errors.Is(err, errs.ErrSoDViolation) {
		t.Fatalf("expected SOD-02 violation when L1 officer acts as 2nd checker, got %v", err)
	}

	// Checker without fresh Step-Up MFA -> 403 STEP_UP_MFA_REQUIRED
	checkerNoMFA := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "checker-2"})
	if _, err := transferUC.CheckHighRiskKYC(checkerNoMFA, "usr-cust", "chk-nomfa", "Verified", "ok"); !errors.Is(err, errs.ErrStepUpMFARequired) {
		t.Fatalf("expected STEP_UP_MFA_REQUIRED, got %v", err)
	}

	// Distinct checker with fresh Step-Up MFA succeeds
	checkerFresh := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{TenantID: "ten-1", UserID: "checker-2", MFAVerifiedAt: &freshMFA})
	finalSt, err := transferUC.CheckHighRiskKYC(checkerFresh, "usr-cust", "chk-ok", "Verified", "2nd check confirmed")
	if err != nil || finalSt.Status != "Verified" {
		t.Fatalf("expected 2nd checker Verified, got %+v err=%v", finalSt, err)
	}
	latest, _ := kycRepo.GetLatestByTenantUser(context.Background(), "ten-1", "usr-cust")
	if latest.CheckerID == nil || *latest.CheckerID != "checker-2" {
		t.Fatalf("expected checker_id recorded, got %+v", latest.CheckerID)
	}
}
