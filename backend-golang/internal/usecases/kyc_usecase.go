package usecases

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

const (
	maxKYCDocumentBytes = 10 * 1024 * 1024
	kycUploadURLTTL     = 2 * time.Minute
	kycDownloadURLTTL   = 60 * time.Second
)

type KYCUsecaseDeps struct {
	KYCRepo       domain.KYCRepository
	DocRepo       domain.KYCDocumentTransferRepository
	IdentityRepo  domain.KYCIdentityAndQueueRepository
	UserRepo      domain.UserRepository
	RoleRepo      domain.RoleRepository
	AuthZRepo     domain.AuthZRepository
	AuthZ         domain.AuthZEvaluator
	IdemRepo      domain.IdempotencyRepository
	CredRepo      domain.CredentialRepository
	UoW           domain.UnitOfWork
	Storage       domain.ObjectStorage
	Scanner       domain.AVScanner
	KMS           security.KMSProvider
	AuditRepo     domain.AuditRepository
	NotifRepo     domain.NotificationRepository
	SigningKey    []byte
	BlindIndexKey []byte
}

type kycUsecase struct {
	kycRepo       domain.KYCRepository
	docRepo       domain.KYCDocumentTransferRepository
	identityRepo  domain.KYCIdentityAndQueueRepository
	userRepo      domain.UserRepository
	roleRepo      domain.RoleRepository
	authZRepo     domain.AuthZRepository
	authZ         domain.AuthZEvaluator
	idemRepo      domain.IdempotencyRepository
	credRepo      domain.CredentialRepository
	uow           domain.UnitOfWork
	storage       domain.ObjectStorage
	scanner       domain.AVScanner
	kms           security.KMSProvider
	auditRepo     domain.AuditRepository
	notifRepo     domain.NotificationRepository
	signingKey    []byte
	blindIndexKey []byte
}

// NewKYCUsecase creates a KYCUsecase with basic dependencies (prefer NewKYCUsecaseWithDeps).
func NewKYCUsecase(kr domain.KYCRepository, ur domain.UserRepository) domain.KYCUsecase {
	var idRepo domain.KYCIdentityAndQueueRepository
	if r, ok := kr.(domain.KYCIdentityAndQueueRepository); ok {
		idRepo = r
	}
	return &kycUsecase{
		kycRepo:      kr,
		identityRepo: idRepo,
		userRepo:     ur,
	}
}

// NewKYCUsecaseWithDeps initializes a tenant-isolated, transactional KYCUsecase.
func NewKYCUsecaseWithDeps(deps KYCUsecaseDeps) domain.KYCUsecase {
	docRepo := deps.DocRepo
	if docRepo == nil {
		if tr, ok := deps.KYCRepo.(domain.KYCDocumentTransferRepository); ok {
			docRepo = tr
		}
	}
	idRepo := deps.IdentityRepo
	if idRepo == nil {
		if ir, ok := deps.KYCRepo.(domain.KYCIdentityAndQueueRepository); ok {
			idRepo = ir
		}
	}
	return &kycUsecase{
		kycRepo:       deps.KYCRepositoryOrFallback(),
		docRepo:       docRepo,
		identityRepo:  idRepo,
		userRepo:      deps.UserRepo,
		roleRepo:      deps.RoleRepo,
		authZRepo:     deps.AuthZRepo,
		authZ:         deps.AuthZ,
		idemRepo:      deps.IdemRepo,
		credRepo:      deps.CredRepo,
		uow:           deps.UoW,
		storage:       deps.Storage,
		scanner:       deps.Scanner,
		kms:           deps.KMS,
		auditRepo:     deps.AuditRepo,
		notifRepo:     deps.NotifRepo,
		signingKey:    deps.SigningKey,
		blindIndexKey: deps.BlindIndexKey,
	}
}

func (d KYCUsecaseDeps) KYCRepositoryOrFallback() domain.KYCRepository {
	return d.KYCRepo
}

type kycTransferTokenPayload struct {
	Kind           string `json:"k"` // "upload" | "download"
	DocumentID     string `json:"d"`
	VerificationID string `json:"v"`
	TenantID       string `json:"t"`
	UserID         string `json:"u"`
	MimeType       string `json:"m"`
	FileSize       int64  `json:"s"`
	SHA256Hash     string `json:"h"`
	ExpiresAt      int64  `json:"e"`
}

func (u *kycUsecase) signTransferToken(p kycTransferTokenPayload) (string, error) {
	if len(u.signingKey) == 0 {
		return "", fmt.Errorf("%w: kyc transfer signing key unavailable", errs.ErrServiceUnavailable)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, u.signingKey)
	_, _ = mac.Write([]byte(encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + sig, nil
}

func (u *kycUsecase) verifyTransferToken(token, expectedKind string) (*kycTransferTokenPayload, error) {
	if len(u.signingKey) == 0 {
		return nil, fmt.Errorf("%w: kyc transfer signing key unavailable", errs.ErrServiceUnavailable)
	}
	parts := strings.SplitN(strings.TrimSpace(token), ".", 2)
	if len(parts) != 2 {
		return nil, errs.ErrUnauthorized
	}
	mac := hmac.New(sha256.New, u.signingKey)
	_, _ = mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, errs.ErrUnauthorized
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errs.ErrUnauthorized
	}
	var p kycTransferTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, errs.ErrUnauthorized
	}
	if p.Kind != expectedKind || time.Now().UTC().Unix() > p.ExpiresAt {
		return nil, errs.ErrUnauthorized
	}
	return &p, nil
}

func (u *kycUsecase) SubmitKYC(ctx context.Context, targetUserID, idempotencyKey string, documents []domain.KYCDocument) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrValidation)
	}
	if actor.UserID != targetUserID {
		return nil, fmt.Errorf("%w: cannot submit KYC for another user", errs.ErrForbidden)
	}
	if u.kycRepo == nil || u.userRepo == nil {
		return nil, fmt.Errorf("%w: KYC persistence unavailable", errs.ErrServiceUnavailable)
	}

	normalizedDocs, err := validateKYCDocuments(documents)
	if err != nil {
		return nil, err
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	idemScope := fmt.Sprintf("kyc:submit:%s:%s", actor.TenantID, actor.UserID)
	reqHash := hashKYCDocuments(normalizedDocs)
	now := time.Now().UTC()

	var result *domain.KYCStatus
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "ciam:kyc:submit") {
			return fmt.Errorf("%w: missing required permission ciam:kyc:submit", errs.ErrForbidden)
		}

		if idemKey != "" {
			if cached, idemErr := acquireIdempotencyInTx[domain.KYCStatus](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = cached
				return nil
			}
		}

		user, err := u.userRepo.GetByID(txCtx, targetUserID)
		if err != nil {
			return err
		}
		if user == nil {
			return errs.ErrNotFound
		}

		existing, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if existing != nil && (existing.Status == "Pending" || existing.Status == "Verified") {
			return fmt.Errorf("%w: KYC verification is already %s", errs.ErrConflict, strings.ToLower(existing.Status))
		}

		verifID := newUUIDv7String()
		docsToStore := make([]domain.KYCDocument, len(normalizedDocs))
		for i, doc := range normalizedDocs {
			docID := newUUIDv7String()
			docsToStore[i] = domain.KYCDocument{
				ID:             docID,
				VerificationID: verifID,
				DocType:        doc.DocType,
				BucketStage:    "quarantine",
				// S3Key is always server-derived metadata; client paths/URLs are ignored.
				S3Key:      fmt.Sprintf("metadata-only/%s/%s/%s", actor.TenantID, verifID, docID),
				FileName:   doc.FileName,
				MimeType:   doc.MimeType,
				FileSize:   doc.FileSize,
				SHA256Hash: doc.SHA256Hash,
				CreatedAt:  now,
			}
		}

		verif := &domain.KYCVerification{
			ID:          verifID,
			TenantID:    actor.TenantID,
			UserID:      targetUserID,
			Status:      "Pending",
			IsHighRisk:  false,
			SubmittedAt: now,
		}
		if err := u.kycRepo.StoreVerification(txCtx, verif); err != nil {
			return err
		}
		for i := range docsToStore {
			if err := u.kycRepo.StoreDocument(txCtx, &docsToStore[i]); err != nil {
				return err
			}
		}
		if err := u.kycRepo.UpdateUserKYCStatus(txCtx, targetUserID, "Pending"); err != nil {
			return err
		}

		res := &domain.KYCStatus{
			VerificationID: verifID,
			TenantID:       actor.TenantID,
			UserID:         targetUserID,
			Status:         "Pending",
			SubmittedAt:    &now,
			Documents:      docsToStore,
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, res); err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (u *kycUsecase) GetKYCStatus(ctx context.Context, targetUserID string) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrValidation)
	}
	if u.kycRepo == nil || u.userRepo == nil {
		return nil, fmt.Errorf("%w: KYC persistence unavailable", errs.ErrServiceUnavailable)
	}

	if actor.UserID == targetUserID {
		if err := u.requireAnyPermission(ctx, actor.TenantID, actor.UserID, "ciam:profile:read", "ciam:kyc:submit", "kyc:verification:read"); err != nil {
			return nil, err
		}
	} else {
		if err := u.requireAnyPermission(ctx, actor.TenantID, actor.UserID, "kyc:verification:read"); err != nil {
			return nil, err
		}
		if err := u.ensureTargetInTenant(ctx, actor.TenantID, targetUserID); err != nil {
			return nil, err
		}
	}

	verif, err := u.kycRepo.GetLatestByTenantUser(ctx, actor.TenantID, targetUserID)
	if err != nil {
		return nil, err
	}
	if verif != nil {
		docs := verif.Documents
		if docs == nil {
			docs = []domain.KYCDocument{}
		}
		identityProfile := u.decryptVerificationIdentity(ctx, verif)
		return &domain.KYCStatus{
			VerificationID:  verif.ID,
			TenantID:        actor.TenantID,
			UserID:          targetUserID,
			Status:          verif.Status,
			IsHighRisk:      verif.IsHighRisk,
			HasIdentity:     verif.IdentityDataEnc != "",
			Identity:        identityProfile,
			SubmittedAt:     &verif.SubmittedAt,
			ReviewedBy:      verif.ReviewerID,
			CheckerID:       verif.CheckerID,
			ReviewedAt:      verif.ReviewedAt,
			Documents:       docs,
			RejectionReason: verif.ReviewerNote,
		}, nil
	}

	user, err := u.userRepo.GetByID(ctx, targetUserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}
	return &domain.KYCStatus{
		TenantID:  actor.TenantID,
		UserID:    targetUserID,
		Status:    user.KYCStatus,
		Documents: []domain.KYCDocument{},
	}, nil
}

func (u *kycUsecase) ReviewKYC(ctx context.Context, targetUserID, idempotencyKey, status, note string) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	status = strings.TrimSpace(status)
	note = strings.TrimSpace(note)
	if targetUserID == "" || status == "" {
		return nil, fmt.Errorf("%w: userID and status are required", errs.ErrValidation)
	}
	if actor.UserID == targetUserID {
		return nil, fmt.Errorf("%w: self-review of KYC is not permitted", errs.ErrForbidden)
	}
	if !isAllowedKYCReviewDecision(status) {
		return nil, fmt.Errorf("%w: invalid review status %q (allowed: Verified, Failed, Suspicious)", errs.ErrValidation, status)
	}
	if len(note) > 1000 {
		return nil, fmt.Errorf("%w: note exceeds 1000 characters", errs.ErrValidation)
	}
	if u.kycRepo == nil {
		return nil, fmt.Errorf("%w: KYC persistence unavailable", errs.ErrServiceUnavailable)
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	idemScope := fmt.Sprintf("kyc:review:%s:%s:%s", actor.TenantID, actor.UserID, targetUserID)
	reqHash := hashCanonicalParts(status, note)
	now := time.Now().UTC()

	var result *domain.KYCStatus
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "kyc:verification:decide_l1") {
			return fmt.Errorf("%w: missing required permission kyc:verification:decide_l1", errs.ErrForbidden)
		}

		if err := u.ensureTargetInTenant(txCtx, actor.TenantID, targetUserID); err != nil {
			return err
		}

		if idemKey != "" {
			if cached, idemErr := acquireIdempotencyInTx[domain.KYCStatus](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = cached
				return nil
			}
		}

		verif, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if verif == nil {
			return errs.ErrNotFound
		}
		if verif.IsHighRisk {
			return fmt.Errorf("%w: high-risk KYC requires 2nd checker review", errs.ErrConflict)
		}

		if err := ensureKYCScansComplete(verif.Documents); err != nil {
			return err
		}

		updated, err := u.kycRepo.UpdateVerificationStatusConditional(
			txCtx, actor.TenantID, verif.ID, "Pending", status, actor.UserID, note, now,
		)
		if err != nil {
			return err
		}
		if !updated {
			return fmt.Errorf("%w: KYC verification has already been reviewed", errs.ErrConflict)
		}
		if err := u.kycRepo.UpdateUserKYCStatus(txCtx, targetUserID, status); err != nil {
			return err
		}

		reviewerID := actor.UserID
		noteCopy := note
		res := &domain.KYCStatus{
			VerificationID:  verif.ID,
			TenantID:        actor.TenantID,
			UserID:          targetUserID,
			Status:          status,
			HasIdentity:     verif.IdentityDataEnc != "",
			SubmittedAt:     &verif.SubmittedAt,
			ReviewedBy:      &reviewerID,
			ReviewedAt:      &now,
			Documents:       verif.Documents,
			RejectionReason: &noteCopy,
		}
		if res.Documents == nil {
			res.Documents = []domain.KYCDocument{}
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, res); err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// IssueUploadToken stays fail-closed when transfer storage is unconfigured (Fase 1 harness).
func (u *kycUsecase) IssueUploadToken(ctx context.Context, userID string) (map[string]interface{}, error) {
	if u.storage == nil {
		return nil, fmt.Errorf("%w: presigned KYC document upload URL is not exposed in Fase 1", errs.ErrForbidden)
	}
	resp, err := u.RequestUploadURL(ctx, userID, domain.KYCDocument{
		DocType:    "KTP",
		FileName:   "document.jpg",
		MimeType:   "image/jpeg",
		FileSize:   1024,
		SHA256Hash: strings.Repeat("0", 64),
	})
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"documentId":       resp.DocumentID,
		"verificationId":   resp.VerificationID,
		"uploadUrl":        resp.UploadURL,
		"uploadToken":      resp.UploadToken,
		"expiresInSeconds": resp.ExpiresInSeconds,
	}, nil
}

// RequestUploadURL (Fase 2) registers a quarantine document record and issues a 2-minute signed upload URL.
func (u *kycUsecase) RequestUploadURL(ctx context.Context, targetUserID string, doc domain.KYCDocument) (*domain.KYCUploadURLResponse, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrValidation)
	}
	if actor.UserID != targetUserID {
		return nil, fmt.Errorf("%w: cannot upload KYC document for another user", errs.ErrForbidden)
	}
	if u.storage == nil || u.scanner == nil || u.kms == nil || u.docRepo == nil || u.kycRepo == nil {
		return nil, fmt.Errorf("%w: KYC document transfer unavailable", errs.ErrServiceUnavailable)
	}
	normalized, err := validateKYCDocuments([]domain.KYCDocument{doc})
	if err != nil {
		return nil, err
	}
	d := normalized[0]
	now := time.Now().UTC()
	var docID, verifID string
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "ciam:kyc:submit") {
			return fmt.Errorf("%w: missing required permission ciam:kyc:submit", errs.ErrForbidden)
		}
		existing, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if existing != nil && existing.Status == "Verified" {
			return fmt.Errorf("%w: KYC verification is already verified", errs.ErrConflict)
		}
		if existing != nil && existing.Status == "Pending" {
			verifID = existing.ID
			for _, previous := range existing.Documents {
				if previous.UploadPending() &&
					previous.DocType == d.DocType && previous.FileName == d.FileName &&
					previous.MimeType == d.MimeType && previous.FileSize == d.FileSize && previous.SHA256Hash == d.SHA256Hash {
					docID = previous.ID
					return nil
				}
			}
			if len(existing.Documents) >= 10 {
				return fmt.Errorf("%w: a KYC verification accepts at most 10 documents", errs.ErrConflict)
			}
		} else {
			verifID = newUUIDv7String()
			if err := u.kycRepo.StoreVerification(txCtx, &domain.KYCVerification{
				ID:          verifID,
				TenantID:    actor.TenantID,
				UserID:      targetUserID,
				Status:      "Pending",
				IsHighRisk:  false,
				SubmittedAt: now,
			}); err != nil {
				return err
			}
			if err := u.kycRepo.UpdateUserKYCStatus(txCtx, targetUserID, "Pending"); err != nil {
				return err
			}
		}

		docID = newUUIDv7String()
		s3Key := fmt.Sprintf("quarantine/%s/%s/%s", actor.TenantID, verifID, docID)
		if err := u.kycRepo.StoreDocument(txCtx, &domain.KYCDocument{
			ID:             docID,
			VerificationID: verifID,
			DocType:        d.DocType,
			BucketStage:    "quarantine",
			S3Key:          s3Key,
			FileName:       d.FileName,
			MimeType:       d.MimeType,
			FileSize:       d.FileSize,
			SHA256Hash:     d.SHA256Hash,
			CreatedAt:      now,
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	tok, err := u.signTransferToken(kycTransferTokenPayload{
		Kind:           "upload",
		DocumentID:     docID,
		VerificationID: verifID,
		TenantID:       actor.TenantID,
		UserID:         targetUserID,
		MimeType:       d.MimeType,
		FileSize:       d.FileSize,
		SHA256Hash:     d.SHA256Hash,
		ExpiresAt:      now.Add(kycUploadURLTTL).Unix(),
	})
	if err != nil {
		return nil, err
	}
	return &domain.KYCUploadURLResponse{
		DocumentID:       docID,
		VerificationID:   verifID,
		UploadURL:        "/kyc/quarantine-upload/" + tok,
		UploadToken:      tok,
		BucketStage:      "quarantine",
		ExpiresInSeconds: int(kycUploadURLTTL.Seconds()),
		RequiredMethod:   "PUT",
	}, nil
}

// UploadAndScanQuarantine (Fase 2) stores bytes in quarantine, verifies SHA-256 + magic bytes + AV scan,
// deletes malware / moves clean objects via envelope encryption to the clean bucket.
func (u *kycUsecase) UploadAndScanQuarantine(ctx context.Context, token string, data []byte) (*domain.KYCScanResult, error) {
	if u.storage == nil || u.scanner == nil || u.kms == nil || u.docRepo == nil || u.kycRepo == nil {
		return nil, fmt.Errorf("%w: KYC document transfer unavailable", errs.ErrServiceUnavailable)
	}
	claims, err := u.verifyTransferToken(token, "upload")
	if err != nil {
		return nil, err
	}
	if int64(len(data)) == 0 || int64(len(data)) > maxKYCDocumentBytes || int64(len(data)) != claims.FileSize {
		return nil, fmt.Errorf("%w: uploaded content size does not match declared metadata", errs.ErrValidation)
	}
	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualSHA, claims.SHA256Hash) {
		return nil, fmt.Errorf("%w: uploaded content SHA-256 digest mismatch", errs.ErrValidation)
	}

	doc, verif, err := u.docRepo.GetDocumentByID(ctx, claims.DocumentID)
	if err != nil {
		return nil, err
	}
	if doc == nil || verif == nil || verif.TenantID != claims.TenantID || verif.UserID != claims.UserID {
		return nil, errs.ErrNotFound
	}
	if doc.BucketStage != "quarantine" || verif.Status != "Pending" {
		return nil, fmt.Errorf("%w: upload token already consumed or document finalized", errs.ErrConflict)
	}

	quarantineKey := fmt.Sprintf("%s/%s/%s", verif.TenantID, verif.ID, doc.ID)
	if err := u.storage.PutQuarantine(ctx, quarantineKey, data); err != nil {
		return nil, fmt.Errorf("%w: store quarantine object: %v", errs.ErrServiceUnavailable, err)
	}

	infected, threat, scanErr := u.scanner.Scan(ctx, data)
	if scanErr != nil {
		_ = u.storage.DeleteQuarantine(ctx, quarantineKey)
		return nil, fmt.Errorf("%w: antivirus scan failed: %v", errs.ErrServiceUnavailable, scanErr)
	}
	magicOK := clients.ValidateMagicBytes(doc.MimeType, data)
	if infected || !magicOK {
		_ = u.storage.DeleteQuarantine(ctx, quarantineKey)
		reason := "Malware detected during quarantine scan: " + threat
		if !infected && !magicOK {
			threat = "InvalidMagicBytes"
			reason = fmt.Sprintf("File signature does not match declared MIME type %s", doc.MimeType)
		}
		now := time.Now().UTC()
		err := runInTx(ctx, u.uow, func(txCtx context.Context) error {
			if err := u.docRepo.UpdateDocumentStage(txCtx, doc.ID, "deleted", "", ""); err != nil {
				return err
			}
			updated, err := u.kycRepo.UpdateVerificationStatusConditional(
				txCtx, verif.TenantID, verif.ID, "Pending", "Rejected_Infected", "av-scanner", reason, now,
			)
			if err != nil {
				return err
			}
			if !updated {
				return fmt.Errorf("%w: KYC verification is no longer pending", errs.ErrConflict)
			}
			if err := u.kycRepo.UpdateUserKYCStatus(txCtx, verif.UserID, "Rejected_Infected"); err != nil {
				return err
			}
			if u.notifRepo != nil {
				_ = u.notifRepo.StoreNotification(txCtx, &domain.Notification{
					ID:        newUUIDv7String(),
					TenantID:  verif.TenantID,
					UserID:    verif.UserID,
					Title:     "KYC Document Rejected (Malware / Invalid File)",
					Message:   reason,
					Channel:   "IN_APP",
					Severity:  "Critical",
					Status:    "SENT",
					CreatedAt: now,
				})
			}
			if u.auditRepo != nil {
				_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
					ID:             newUUIDv7String(),
					TenantID:       verif.TenantID,
					Timestamp:      now,
					ActorID:        verif.UserID,
					Action:         "kyc.document.rejected_infected",
					TargetResource: "kyc_document:" + doc.ID,
					Severity:       "CRITICAL",
					Outcome:        "denied",
					RedactedPayload: fmt.Sprintf(
						`{"docId":%q,"threat":%q,"stage":"deleted"}`, doc.ID, threat,
					),
				})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return &domain.KYCScanResult{
			DocumentID:     doc.ID,
			VerificationID: verif.ID,
			ScanStatus:     "infected",
			BucketStage:    "deleted",
			KYCStatus:      "Rejected_Infected",
			Threat:         threat,
		}, nil
	}

	dek, dekRef, err := u.kms.GenerateWrappedDEK(ctx)
	if err != nil {
		_ = u.storage.DeleteQuarantine(ctx, quarantineKey)
		return nil, fmt.Errorf("%w: wrap document DEK: %v", errs.ErrServiceUnavailable, err)
	}
	encrypted, err := security.EncryptBytes(dek, data)
	if err != nil {
		_ = u.storage.DeleteQuarantine(ctx, quarantineKey)
		return nil, fmt.Errorf("%w: encrypt document: %v", errs.ErrServiceUnavailable, err)
	}
	cleanKey := fmt.Sprintf("%s/%s/%s.enc", verif.TenantID, verif.ID, doc.ID)
	if err := u.storage.PutClean(ctx, cleanKey, encrypted); err != nil {
		_ = u.storage.DeleteQuarantine(ctx, quarantineKey)
		return nil, fmt.Errorf("%w: store clean document: %v", errs.ErrServiceUnavailable, err)
	}
	_ = u.storage.DeleteQuarantine(ctx, quarantineKey)

	if err := runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if err := u.docRepo.UpdateDocumentStage(txCtx, doc.ID, "clean", cleanKey, dekRef); err != nil {
			return err
		}
		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       verif.TenantID,
				Timestamp:      time.Now().UTC(),
				ActorID:        verif.UserID,
				Action:         "kyc.document.scanned_clean",
				TargetResource: "kyc_document:" + doc.ID,
				Severity:       "INFO",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"docId":%q,"stage":"clean","sha256":%q}`, doc.ID, doc.SHA256Hash,
				),
			})
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return &domain.KYCScanResult{
		DocumentID:     doc.ID,
		VerificationID: verif.ID,
		ScanStatus:     "clean",
		BucketStage:    "clean",
		KYCStatus:      verif.Status,
	}, nil
}

// RequestDownloadURL (Fase 2) checks tenant + kyc:document:download, logs PII access, and issues a 60s signed URL.
func (u *kycUsecase) RequestDownloadURL(ctx context.Context, docID string) (*domain.KYCDownloadURLResponse, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	docID = strings.TrimSpace(docID)
	if docID == "" {
		return nil, fmt.Errorf("%w: docID required", errs.ErrValidation)
	}
	if u.docRepo == nil || u.storage == nil {
		return nil, fmt.Errorf("%w: KYC document transfer unavailable", errs.ErrServiceUnavailable)
	}
	if err := u.requireAnyPermission(ctx, actor.TenantID, actor.UserID, "kyc:document:download"); err != nil {
		return nil, err
	}
	doc, verif, err := u.docRepo.GetDocumentByID(ctx, docID)
	if err != nil {
		return nil, err
	}
	if doc == nil || verif == nil || verif.TenantID != actor.TenantID {
		return nil, errs.ErrNotFound
	}
	if doc.BucketStage != "clean" || doc.DEKKMSRef == "" {
		return nil, fmt.Errorf("%w: document is not available in clean storage (stage=%s)", errs.ErrConflict, doc.BucketStage)
	}

	now := time.Now().UTC()
	tok, err := u.signTransferToken(kycTransferTokenPayload{
		Kind:           "download",
		DocumentID:     doc.ID,
		VerificationID: verif.ID,
		TenantID:       verif.TenantID,
		UserID:         actor.UserID,
		MimeType:       doc.MimeType,
		FileSize:       doc.FileSize,
		SHA256Hash:     doc.SHA256Hash,
		ExpiresAt:      now.Add(kycDownloadURLTTL).Unix(),
	})
	if err != nil {
		return nil, err
	}
	if u.auditRepo != nil {
		_ = u.auditRepo.Store(ctx, &domain.AuditLog{
			ID:             newUUIDv7String(),
			TenantID:       actor.TenantID,
			Timestamp:      now,
			ActorID:        actor.UserID,
			Action:         "kyc.document.download_url_issued",
			TargetResource: "kyc_document:" + doc.ID,
			Severity:       "INFO",
			Outcome:        "success",
			RedactedPayload: fmt.Sprintf(
				`{"docId":%q,"subjectUserId":%q,"ttlSeconds":%d}`, doc.ID, verif.UserID, int(kycDownloadURLTTL.Seconds()),
			),
		})
	}
	return &domain.KYCDownloadURLResponse{
		DocumentID:       doc.ID,
		FileName:         doc.FileName,
		MimeType:         doc.MimeType,
		FileSize:         doc.FileSize,
		DownloadURL:      fmt.Sprintf("/documents/%s/content?token=%s", doc.ID, tok),
		ExpiresInSeconds: int(kycDownloadURLTTL.Seconds()),
	}, nil
}

// DownloadCleanDocument (Fase 2) validates a 60s signed download token and decrypts the clean document bytes.
func (u *kycUsecase) DownloadCleanDocument(ctx context.Context, docID, token string) ([]byte, string, string, error) {
	if u.docRepo == nil || u.storage == nil || u.kms == nil {
		return nil, "", "", fmt.Errorf("%w: KYC document transfer unavailable", errs.ErrServiceUnavailable)
	}
	claims, err := u.verifyTransferToken(token, "download")
	if err != nil {
		return nil, "", "", err
	}
	if claims.DocumentID != strings.TrimSpace(docID) {
		return nil, "", "", errs.ErrForbidden
	}
	doc, verif, err := u.docRepo.GetDocumentByID(ctx, docID)
	if err != nil {
		return nil, "", "", err
	}
	if doc == nil || verif == nil || verif.TenantID != claims.TenantID || doc.BucketStage != "clean" {
		return nil, "", "", errs.ErrNotFound
	}
	encrypted, err := u.storage.GetClean(ctx, doc.S3Key)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: read clean object: %v", errs.ErrNotFound, err)
	}
	dek, err := u.kms.UnwrapDEK(ctx, doc.DEKKMSRef)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: unwrap document DEK: %v", errs.ErrServiceUnavailable, err)
	}
	plain, err := security.DecryptBytes(dek, encrypted)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: decrypt document: %v", errs.ErrServiceUnavailable, err)
	}
	return plain, doc.FileName, doc.MimeType, nil
}

// EscalateHighRisk (Fase 3) flags a pending KYC submission as high-risk for mandatory 2nd-checker decision.
func (u *kycUsecase) EscalateHighRisk(ctx context.Context, targetUserID, note string) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	note = strings.TrimSpace(note)
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrValidation)
	}
	if actor.UserID == targetUserID {
		return nil, fmt.Errorf("%w: self-review of KYC is not permitted", errs.ErrForbidden)
	}
	if u.docRepo == nil || u.kycRepo == nil {
		return nil, fmt.Errorf("%w: KYC persistence unavailable", errs.ErrServiceUnavailable)
	}

	var result *domain.KYCStatus
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "kyc:verification:decide_l1") {
			return fmt.Errorf("%w: missing required permission kyc:verification:decide_l1", errs.ErrForbidden)
		}
		if err := u.ensureTargetInTenant(txCtx, actor.TenantID, targetUserID); err != nil {
			return err
		}
		verif, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if verif == nil {
			return errs.ErrNotFound
		}
		if verif.Status != "Pending" {
			return fmt.Errorf("%w: KYC verification is already finalized", errs.ErrConflict)
		}
		if err := ensureKYCScansComplete(verif.Documents); err != nil {
			return err
		}

		updated, err := u.docRepo.MarkVerificationHighRisk(txCtx, actor.TenantID, verif.ID, actor.UserID, note)
		if err != nil {
			return err
		}
		if !updated {
			return fmt.Errorf("%w: KYC verification is no longer pending", errs.ErrConflict)
		}
		rev := actor.UserID
		noteCopy := note
		result = &domain.KYCStatus{
			VerificationID:  verif.ID,
			TenantID:        actor.TenantID,
			UserID:          targetUserID,
			Status:          "Pending",
			IsHighRisk:      true,
			HasIdentity:     verif.IdentityDataEnc != "",
			SubmittedAt:     &verif.SubmittedAt,
			ReviewedBy:      &rev,
			Documents:       verif.Documents,
			RejectionReason: &noteCopy,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// CheckHighRiskKYC (Fase 3) executes 2nd-checker final decision on high-risk KYC (SOD-02 + Step-Up MFA <5m).
func (u *kycUsecase) CheckHighRiskKYC(ctx context.Context, targetUserID, idempotencyKey, status, note string) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	status = strings.TrimSpace(status)
	note = strings.TrimSpace(note)
	if targetUserID == "" || status == "" {
		return nil, fmt.Errorf("%w: userID and status are required", errs.ErrValidation)
	}
	if actor.UserID == targetUserID {
		return nil, fmt.Errorf("%w: self-review of KYC is not permitted", errs.ErrForbidden)
	}
	if !isAllowedKYCReviewDecision(status) {
		return nil, fmt.Errorf("%w: invalid review status %q", errs.ErrValidation, status)
	}
	if actor.MFAVerifiedAt == nil || time.Since(*actor.MFAVerifiedAt) > stepUpMFAMaxAge {
		return nil, fmt.Errorf("%w: 2nd checker KYC decision requires Step-Up MFA within 5 minutes", errs.ErrStepUpMFARequired)
	}
	if u.docRepo == nil || u.kycRepo == nil {
		return nil, fmt.Errorf("%w: KYC persistence unavailable", errs.ErrServiceUnavailable)
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	idemScope := fmt.Sprintf("kyc:check:%s:%s:%s", actor.TenantID, actor.UserID, targetUserID)
	reqHash := hashCanonicalParts("check", status, note)
	now := time.Now().UTC()

	var result *domain.KYCStatus
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "kyc:verification:decide_checker") {
			return fmt.Errorf("%w: missing required permission kyc:verification:decide_checker", errs.ErrForbidden)
		}
		if err := u.ensureTargetInTenant(txCtx, actor.TenantID, targetUserID); err != nil {
			return err
		}
		if idemKey != "" {
			if cached, idemErr := acquireIdempotencyInTx[domain.KYCStatus](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = cached
				return nil
			}
		}

		verif, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if verif == nil {
			return errs.ErrNotFound
		}
		if !verif.IsHighRisk {
			return fmt.Errorf("%w: KYC verification is not marked high-risk", errs.ErrConflict)
		}
		if verif.ReviewerID != nil && *verif.ReviewerID == actor.UserID {
			return fmt.Errorf("%w: L1 reviewer cannot act as 2nd high-risk checker (SOD-02)", errs.ErrSoDViolation)
		}

		if err := ensureKYCScansComplete(verif.Documents); err != nil {
			return err
		}

		updated, err := u.docRepo.ApproveHighRiskByChecker(txCtx, actor.TenantID, verif.ID, actor.UserID, status, note, now)
		if err != nil {
			return err
		}
		if !updated {
			return fmt.Errorf("%w: high-risk KYC verification already finalized", errs.ErrRequestAlreadyFinalized)
		}
		if err := u.kycRepo.UpdateUserKYCStatus(txCtx, targetUserID, status); err != nil {
			return err
		}
		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       actor.TenantID,
				Timestamp:      now,
				ActorID:        actor.UserID,
				Action:         "kyc.verification.checker_decided",
				TargetResource: "kyc_verification:" + verif.ID,
				Severity:       "INFO",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"targetUserId":%q,"status":%q}`, targetUserID, status,
				),
			})
		}

		checkerID := actor.UserID
		noteCopy := note
		res := &domain.KYCStatus{
			VerificationID:  verif.ID,
			TenantID:        actor.TenantID,
			UserID:          targetUserID,
			Status:          status,
			IsHighRisk:      true,
			HasIdentity:     verif.IdentityDataEnc != "",
			SubmittedAt:     &verif.SubmittedAt,
			ReviewedBy:      verif.ReviewerID,
			CheckerID:       &checkerID,
			ReviewedAt:      &now,
			Documents:       verif.Documents,
			RejectionReason: &noteCopy,
		}
		if res.Documents == nil {
			res.Documents = []domain.KYCDocument{}
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, res); err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (u *kycUsecase) ensureTargetInTenant(ctx context.Context, tenantID, targetUserID string) error {
	if u.roleRepo == nil {
		return fmt.Errorf("%w: membership resolver unavailable", errs.ErrServiceUnavailable)
	}
	_, _, err := u.roleRepo.ResolveTenantMembership(ctx, tenantID, targetUserID)
	return err
}

func (u *kycUsecase) requireAnyPermission(ctx context.Context, tenantID, userID string, perms ...string) error {
	if u.authZ != nil {
		for _, perm := range perms {
			allowed, err := u.authZ.CheckPermission(ctx, domain.AuthZRequest{
				TenantID: tenantID,
				UserID:   userID,
				OwnerID:  userID,
				Action:   perm,
			})
			if err != nil {
				return fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
			}
			if allowed {
				return nil
			}
		}
		return errs.ErrForbidden
	}
	if u.authZRepo == nil {
		return fmt.Errorf("%w: authorizer unavailable", errs.ErrServiceUnavailable)
	}
	state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, tenantID, userID)
	if err != nil {
		return fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
		return errs.ErrForbidden
	}
	if !hasAnyPerm(toPermSet(state.Permissions), perms...) {
		return errs.ErrForbidden
	}
	return nil
}

func validateKYCDocuments(docs []domain.KYCDocument) ([]domain.KYCDocument, error) {
	if len(docs) == 0 || len(docs) > 10 {
		return nil, fmt.Errorf("%w: between 1 and 10 KYC document metadata items required", errs.ErrValidation)
	}
	out := make([]domain.KYCDocument, len(docs))
	for i, d := range docs {
		docType := strings.ToUpper(strings.TrimSpace(d.DocType))
		switch docType {
		case "KTP", "PASSPORT", "SELFIE", "SELFIE_WITH_KTP", "NPWP", "SIM", "KK", "OTHER":
		default:
			return nil, fmt.Errorf("%w: invalid docType %q (allowed: KTP, PASSPORT, SELFIE, SELFIE_WITH_KTP, NPWP, SIM, KK, OTHER)", errs.ErrValidation, d.DocType)
		}

		fileName := strings.TrimSpace(d.FileName)
		if !isSafeBasename(fileName) {
			return nil, fmt.Errorf("%w: fileName must be a plain filename without paths or control characters", errs.ErrValidation)
		}

		mimeType := strings.ToLower(strings.TrimSpace(d.MimeType))
		switch mimeType {
		case "image/jpeg", "image/png", "application/pdf":
		default:
			return nil, fmt.Errorf("%w: unsupported mimeType %q", errs.ErrValidation, d.MimeType)
		}

		if d.FileSize <= 0 || d.FileSize > maxKYCDocumentBytes {
			return nil, fmt.Errorf("%w: fileSize must be between 1 and %d bytes", errs.ErrValidation, maxKYCDocumentBytes)
		}

		shaHex := strings.ToLower(strings.TrimSpace(d.SHA256Hash))
		decoded, err := hex.DecodeString(shaHex)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("%w: sha256Hash must be a valid 64-character hex SHA-256 digest", errs.ErrValidation)
		}

		out[i] = domain.KYCDocument{
			DocType:    docType,
			FileName:   fileName,
			MimeType:   mimeType,
			FileSize:   d.FileSize,
			SHA256Hash: shaHex,
		}
	}
	return out, nil
}

func isSafeBasename(name string) bool {
	if name == "" || len(name) > 255 {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "://") ||
		strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isAllowedKYCReviewDecision(status string) bool {
	switch status {
	case "Verified", "Failed", "Suspicious":
		return true
	default:
		return false
	}
}

func hashKYCDocuments(docs []domain.KYCDocument) string {
	parts := make([]string, 0, len(docs)*5)
	for _, d := range docs {
		parts = append(parts, d.DocType, d.FileName, d.MimeType, fmt.Sprintf("%d", d.FileSize), d.SHA256Hash)
	}
	return hashCanonicalParts(parts...)
}

func ensureKYCScansComplete(documents []domain.KYCDocument) error {
	for _, doc := range documents {
		if doc.UploadPending() {
			return fmt.Errorf("%w: KYC documents are still awaiting a clean scan", errs.ErrConflict)
		}
	}
	return nil
}

// UpsertKYCIdentity validates, blind-indexes, encrypts with KMS envelope DEK, and saves KTP/biodata identity details.
func (u *kycUsecase) UpsertKYCIdentity(
	ctx context.Context,
	targetUserID, idempotencyKey string,
	profile domain.KYCIdentityProfile,
	acceptKYCConsent bool,
	consentVersion, ipAddress string,
) (*domain.KYCStatus, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrValidation)
	}
	if actor.UserID != targetUserID {
		return nil, fmt.Errorf("%w: cannot submit KYC identity for another user", errs.ErrForbidden)
	}
	if !acceptKYCConsent {
		return nil, fmt.Errorf("%w: KYC data processing consent (acceptKycConsent) is required", errs.ErrValidation)
	}
	if u.kycRepo == nil || u.identityRepo == nil || u.userRepo == nil || u.kms == nil || len(u.blindIndexKey) == 0 {
		return nil, fmt.Errorf("%w: KYC identity encryption unavailable", errs.ErrServiceUnavailable)
	}

	now := time.Now().UTC()
	norm, err := validateKYCIdentityProfile(profile, now)
	if err != nil {
		return nil, err
	}
	rawProfile, err := json.Marshal(norm)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal KYC identity profile", errs.ErrInternal)
	}
	consentVer := nonEmpty(strings.TrimSpace(consentVersion), "2026-12")
	idemKey := strings.TrimSpace(idempotencyKey)
	idemScope := fmt.Sprintf("kyc:identity:%s:%s", actor.TenantID, actor.UserID)
	reqHash := hashCanonicalParts(
		norm.NIK, norm.FullName, norm.BirthPlace, norm.BirthDate,
		norm.Address, norm.Gender, norm.Nationality, norm.NPWP, norm.Occupation, consentVer,
	)

	var result *domain.KYCStatus
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if _, permSet, authErr := lockAuthoritativeActorStateInTx(txCtx, u.authZRepo, actor, ""); authErr != nil {
			return authErr
		} else if !hasAnyPerm(permSet, "ciam:kyc:submit") {
			return fmt.Errorf("%w: missing required permission ciam:kyc:submit", errs.ErrForbidden)
		}

		if idemKey != "" {
			if cached, idemErr := acquireIdempotencyInTx[domain.KYCStatus](txCtx, u.idemRepo, idemScope, idemKey, reqHash); idemErr != nil {
				return idemErr
			} else if cached != nil {
				result = cached
				return nil
			}
		}

		user, err := u.userRepo.GetByID(txCtx, targetUserID)
		if err != nil {
			return err
		}
		if user == nil {
			return errs.ErrNotFound
		}

		nikBlind := security.BlindIndex(u.blindIndexKey, norm.NIK)
		dup, err := u.identityRepo.ExistsActiveNIKForOtherUser(txCtx, actor.TenantID, nikBlind, targetUserID)
		if err != nil {
			return err
		}
		if dup {
			return fmt.Errorf("%w: NIK is already registered on another active KYC verification", errs.ErrConflict)
		}

		dek, dekRef, err := u.kms.GenerateWrappedDEK(txCtx)
		if err != nil {
			return fmt.Errorf("%w: wrap KYC identity DEK: %v", errs.ErrServiceUnavailable, err)
		}
		identityEnc, err := security.EncryptPII(dek, string(rawProfile))
		if err != nil {
			return fmt.Errorf("%w: encrypt KYC identity: %v", errs.ErrServiceUnavailable, err)
		}

		existing, err := u.kycRepo.GetLatestByTenantUser(txCtx, actor.TenantID, targetUserID)
		if err != nil {
			return err
		}
		if existing != nil && existing.Status == "Verified" {
			return fmt.Errorf("%w: KYC verification is already verified", errs.ErrConflict)
		}

		var verifID string
		var submittedAt time.Time
		docs := []domain.KYCDocument{}
		if existing != nil && existing.Status == "Pending" {
			if err := u.identityRepo.UpsertVerificationIdentity(txCtx, actor.TenantID, existing.ID, nikBlind, identityEnc, dekRef); err != nil {
				return err
			}
			verifID = existing.ID
			submittedAt = existing.SubmittedAt
			if existing.Documents != nil {
				docs = existing.Documents
			}
		} else {
			verifID = newUUIDv7String()
			submittedAt = now
			if err := u.kycRepo.StoreVerification(txCtx, &domain.KYCVerification{
				ID:                verifID,
				TenantID:          actor.TenantID,
				UserID:            targetUserID,
				Status:            "Pending",
				IsHighRisk:        false,
				NIKBlindIdx:       nikBlind,
				IdentityDataEnc:   identityEnc,
				IdentityDEKKMSRef: dekRef,
				SubmittedAt:       submittedAt,
			}); err != nil {
				return err
			}
			if err := u.kycRepo.UpdateUserKYCStatus(txCtx, targetUserID, "Pending"); err != nil {
				return err
			}
		}

		if u.credRepo != nil {
			if err := u.credRepo.RecordConsents(txCtx, []domain.UserConsent{{
				UserID:        targetUserID,
				PolicyType:    "kyc",
				PolicyVersion: consentVer,
				IPAddress:     nonEmpty(strings.TrimSpace(ipAddress), "127.0.0.1"),
				AcceptedAt:    now,
			}}); err != nil {
				return fmt.Errorf("%w: record KYC consent: %v", errs.ErrServiceUnavailable, err)
			}
		}

		if u.auditRepo != nil {
			_ = u.auditRepo.Store(txCtx, &domain.AuditLog{
				ID:             newUUIDv7String(),
				TenantID:       actor.TenantID,
				Timestamp:      now,
				ActorID:        actor.UserID,
				Action:         "kyc.identity.submitted",
				TargetResource: "kyc_verification:" + verifID,
				Severity:       "INFO",
				Outcome:        "success",
				RedactedPayload: fmt.Sprintf(
					`{"verificationId":%q,"hasNpwp":%t,"consentVersion":%q}`, verifID, norm.NPWP != "", consentVer,
				),
			})
		}

		res := &domain.KYCStatus{
			VerificationID: verifID,
			TenantID:       actor.TenantID,
			UserID:         targetUserID,
			Status:         "Pending",
			HasIdentity:    true,
			Identity:       &norm,
			SubmittedAt:    &submittedAt,
			Documents:      docs,
		}
		if err := completeIdempotencyInTx(txCtx, u.idemRepo, idemScope, idemKey, 200, res); err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// ListVerifications lists tenant KYC verifications for reviewer/admin queues without bulk-decrypting PII.
func (u *kycUsecase) ListVerifications(ctx context.Context, status string, page, limit int) ([]domain.KYCStatus, int, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, 0, err
	}
	if u.identityRepo == nil {
		return nil, 0, fmt.Errorf("%w: KYC queue repository unavailable", errs.ErrServiceUnavailable)
	}
	if err := u.requireAnyPermission(ctx, actor.TenantID, actor.UserID, "kyc:verification:read"); err != nil {
		return nil, 0, err
	}
	status = strings.TrimSpace(status)
	if status != "" {
		switch status {
		case "Pending", "Verified", "Failed", "Suspicious", "Rejected_Infected":
		default:
			return nil, 0, fmt.Errorf("%w: invalid KYC status filter %q", errs.ErrValidation, status)
		}
	}
	if page < 1 {
		page = 1
	}
	if limit <= 0 {
		limit = 20
	} else if limit > 100 {
		limit = 100
	}
	offset := (page - 1) * limit
	verifs, total, err := u.identityRepo.ListVerificationsByTenant(ctx, actor.TenantID, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	out := make([]domain.KYCStatus, 0, len(verifs))
	for _, v := range verifs {
		docs := v.Documents
		if docs == nil {
			docs = []domain.KYCDocument{}
		}
		submitted := v.SubmittedAt
		out = append(out, domain.KYCStatus{
			VerificationID:  v.ID,
			TenantID:        v.TenantID,
			UserID:          v.UserID,
			Status:          v.Status,
			IsHighRisk:      v.IsHighRisk,
			HasIdentity:     v.IdentityDataEnc != "",
			SubmittedAt:     &submitted,
			ReviewedBy:      v.ReviewerID,
			CheckerID:       v.CheckerID,
			ReviewedAt:      v.ReviewedAt,
			Documents:       docs,
			RejectionReason: v.ReviewerNote,
		})
	}
	return out, total, nil
}

func (u *kycUsecase) decryptVerificationIdentity(ctx context.Context, verif *domain.KYCVerification) *domain.KYCIdentityProfile {
	if verif == nil || verif.IdentityDataEnc == "" || verif.IdentityDEKKMSRef == "" || u.kms == nil {
		return nil
	}
	dek, err := u.kms.UnwrapDEK(ctx, verif.IdentityDEKKMSRef)
	if err != nil {
		return nil
	}
	plain, err := security.DecryptPII(dek, verif.IdentityDataEnc)
	if err != nil {
		return nil
	}
	var profile domain.KYCIdentityProfile
	if err := json.Unmarshal([]byte(plain), &profile); err != nil {
		return nil
	}
	return &profile
}

func validateKYCIdentityProfile(in domain.KYCIdentityProfile, now time.Time) (domain.KYCIdentityProfile, error) {
	nik, ok := normalizeIdentifierDigits(in.NIK)
	if !ok || len(nik) != 16 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: nik must contain exactly 16 digits", errs.ErrValidation)
	}
	fullName := strings.TrimSpace(in.FullName)
	if len(fullName) < 2 || len(fullName) > 128 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: fullName must be between 2 and 128 characters", errs.ErrValidation)
	}
	birthPlace := strings.TrimSpace(in.BirthPlace)
	if len(birthPlace) > 128 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: birthPlace exceeds 128 characters", errs.ErrValidation)
	}
	birthDate := strings.TrimSpace(in.BirthDate)
	if birthDate != "" {
		parsed, err := time.Parse("2006-01-02", birthDate)
		if err != nil || parsed.After(now) {
			return domain.KYCIdentityProfile{}, fmt.Errorf("%w: birthDate must be valid YYYY-MM-DD not in the future", errs.ErrValidation)
		}
	}
	address := strings.TrimSpace(in.Address)
	if len(address) > 500 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: address exceeds 500 characters", errs.ErrValidation)
	}
	gender := strings.ToUpper(strings.TrimSpace(in.Gender))
	if gender != "" && gender != "M" && gender != "F" && gender != "OTHER" {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: gender must be M, F, or OTHER", errs.ErrValidation)
	}
	nationality := strings.TrimSpace(in.Nationality)
	if nationality == "" {
		nationality = "ID"
	} else if len(nationality) > 64 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: nationality exceeds 64 characters", errs.ErrValidation)
	}
	npwpRaw := strings.TrimSpace(in.NPWP)
	npwp := ""
	if npwpRaw != "" {
		var npwpOK bool
		npwp, npwpOK = normalizeIdentifierDigits(npwpRaw)
		if !npwpOK || (len(npwp) != 15 && len(npwp) != 16) {
			return domain.KYCIdentityProfile{}, fmt.Errorf("%w: npwp must contain 15 or 16 digits", errs.ErrValidation)
		}
	}
	occupation := strings.TrimSpace(in.Occupation)
	if len(occupation) > 128 {
		return domain.KYCIdentityProfile{}, fmt.Errorf("%w: occupation exceeds 128 characters", errs.ErrValidation)
	}

	return domain.KYCIdentityProfile{
		NIK:         nik,
		FullName:    fullName,
		BirthPlace:  birthPlace,
		BirthDate:   birthDate,
		Address:     address,
		Gender:      gender,
		Nationality: nationality,
		NPWP:        npwp,
		Occupation:  occupation,
	}, nil
}

func normalizeIdentifierDigits(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		switch {
		case ch >= '0' && ch <= '9':
			b.WriteByte(ch)
		case ch == ' ' || ch == '-' || ch == '.':
		default:
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}
