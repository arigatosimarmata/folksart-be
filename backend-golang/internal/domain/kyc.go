package domain

import (
	"context"
	"strings"
	"time"
)

type KYCDocument struct {
	ID             string
	VerificationID string
	DocType        string
	BucketStage    string
	S3Key          string
	FileName       string
	MimeType       string
	FileSize       int64
	SHA256Hash     string
	DEKKMSRef      string
	CreatedAt      time.Time
}

// UploadPending distinguishes binary transfer records from phase-one metadata.
func (d KYCDocument) UploadPending() bool {
	return d.BucketStage == "quarantine" && strings.HasPrefix(d.S3Key, "quarantine/")
}

type KYCIdentityProfile struct {
	NIK         string `json:"nik"`
	FullName    string `json:"fullName"`
	BirthPlace  string `json:"birthPlace,omitempty"`
	BirthDate   string `json:"birthDate,omitempty"`
	Address     string `json:"address,omitempty"`
	Gender      string `json:"gender,omitempty"`
	Nationality string `json:"nationality,omitempty"`
	NPWP        string `json:"npwp,omitempty"`
	Occupation  string `json:"occupation,omitempty"`
}

type KYCVerification struct {
	ID                string
	TenantID          string
	UserID            string
	Status            string // Pending, Verified, Failed, Suspicious, Rejected_Infected
	ConfidenceScore   int
	IsHighRisk        bool
	NIKBlindIdx       string
	IdentityDataEnc   string
	IdentityDEKKMSRef string
	Identity          *KYCIdentityProfile
	ReviewerID        *string
	CheckerID         *string
	ReviewerNote      *string
	SubmittedAt       time.Time
	ReviewedAt        *time.Time
	Documents         []KYCDocument
}

type KYCStatus struct {
	VerificationID  string
	TenantID        string
	UserID          string
	Status          string
	IsHighRisk      bool
	HasIdentity     bool
	Identity        *KYCIdentityProfile
	SubmittedAt     *time.Time
	ReviewedBy      *string
	CheckerID       *string
	ReviewedAt      *time.Time
	Documents       []KYCDocument
	RejectionReason *string
}

type KYCUploadURLResponse struct {
	DocumentID       string
	VerificationID   string
	UploadURL        string
	UploadToken      string
	BucketStage      string
	ExpiresInSeconds int
	RequiredMethod   string
}

type KYCDownloadURLResponse struct {
	DocumentID       string
	FileName         string
	MimeType         string
	FileSize         int64
	DownloadURL      string
	ExpiresInSeconds int
}

type KYCScanResult struct {
	DocumentID     string
	VerificationID string
	ScanStatus     string // clean | infected
	BucketStage    string // clean | deleted
	KYCStatus      string // Pending | Rejected_Infected
	Threat         string
}

type ObjectStorage interface {
	PutQuarantine(ctx context.Context, key string, data []byte) error
	GetQuarantine(ctx context.Context, key string) ([]byte, error)
	DeleteQuarantine(ctx context.Context, key string) error
	PutClean(ctx context.Context, key string, encrypted []byte) error
	GetClean(ctx context.Context, key string) ([]byte, error)
}

type AVScanner interface {
	Scan(ctx context.Context, data []byte) (infected bool, threatName string, err error)
}

type KYCRepository interface {
	GetLatestByTenantUser(ctx context.Context, tenantID, userID string) (*KYCVerification, error)
	StoreVerification(ctx context.Context, kyc *KYCVerification) error
	UpdateVerificationStatusConditional(ctx context.Context, tenantID, verificationID, expectedStatus, newStatus, reviewerID, note string, reviewedAt time.Time) (bool, error)
	StoreDocument(ctx context.Context, doc *KYCDocument) error
	ListDocumentsByVerificationID(ctx context.Context, verificationID string) ([]KYCDocument, error)
	UpdateUserKYCStatus(ctx context.Context, userID, status string) error
}

// KYCDocumentTransferRepository provides Fase 2/3 KYC document transfer, AV state, and 2nd-checker queries.
type KYCDocumentTransferRepository interface {
	GetDocumentByID(ctx context.Context, docID string) (*KYCDocument, *KYCVerification, error)
	UpdateDocumentStage(ctx context.Context, docID, stage, s3Key, dekRef string) error
	MarkVerificationHighRisk(ctx context.Context, tenantID, verificationID, reviewerID, note string) (bool, error)
	ApproveHighRiskByChecker(ctx context.Context, tenantID, verificationID, checkerID, newStatus, note string, reviewedAt time.Time) (bool, error)
}

type KYCUsecase interface {
	SubmitKYC(ctx context.Context, userID, idempotencyKey string, documents []KYCDocument) (*KYCStatus, error)
	GetKYCStatus(ctx context.Context, userID string) (*KYCStatus, error)
	ReviewKYC(ctx context.Context, userID, idempotencyKey, status, note string) (*KYCStatus, error)
	IssueUploadToken(ctx context.Context, userID string) (map[string]interface{}, error)
}

// KYCTransferUsecase covers Fase 2 upload/AV/download and Fase 3 2nd-checker workflows.
type KYCTransferUsecase interface {
	RequestUploadURL(ctx context.Context, userID string, doc KYCDocument) (*KYCUploadURLResponse, error)
	UploadAndScanQuarantine(ctx context.Context, token string, data []byte) (*KYCScanResult, error)
	RequestDownloadURL(ctx context.Context, docID string) (*KYCDownloadURLResponse, error)
	DownloadCleanDocument(ctx context.Context, docID, token string) ([]byte, string, string, error)
	EscalateHighRisk(ctx context.Context, userID, note string) (*KYCStatus, error)
	CheckHighRiskKYC(ctx context.Context, userID, idempotencyKey, status, note string) (*KYCStatus, error)
}

// KYCIdentityAndQueueRepository persists encrypted KTP/identity biodata, NIK uniqueness checks, and tenant KYC queue queries.
type KYCIdentityAndQueueRepository interface {
	UpsertVerificationIdentity(ctx context.Context, tenantID, verificationID, nikBlindIdx, identityEnc, dekRef string) error
	ExistsActiveNIKForOtherUser(ctx context.Context, tenantID, nikBlindIdx, excludeUserID string) (bool, error)
	ListVerificationsByTenant(ctx context.Context, tenantID, status string, limit, offset int) ([]KYCVerification, int, error)
}

// KYCProfileAndQueueUsecase handles encrypted CIAM KTP/identity biodata submission and reviewer queue listing.
type KYCProfileAndQueueUsecase interface {
	UpsertKYCIdentity(ctx context.Context, targetUserID, idempotencyKey string, profile KYCIdentityProfile, acceptKYCConsent bool, consentVersion, ipAddress string) (*KYCStatus, error)
	ListVerifications(ctx context.Context, status string, page, limit int) ([]KYCStatus, int, error)
}
