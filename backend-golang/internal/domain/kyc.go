package domain

import (
	"context"
	"time"
)

type KYCDocument struct {
	ID             string
	VerificationID string
	DocType        string
	S3Key          string
	FileName       string
	MimeType       string
	FileSize       int64
	SHA256Hash     string
	CreatedAt      time.Time
}

type KYCVerification struct {
	ID              string
	UserID          string
	Status          string // Pending, Verified, Failed, Suspicious
	ConfidenceScore int
	ReviewerID      *string
	ReviewerNote    *string
	SubmittedAt     time.Time
	ReviewedAt      *time.Time
	Documents       []KYCDocument
}

type KYCStatus struct {
	UserID          string
	Status          string
	SubmittedAt     *time.Time
	ReviewedBy      *string
	ReviewedAt      *time.Time
	Documents       []KYCDocument
	RejectionReason *string
}

type KYCRepository interface {
	GetByUserID(ctx context.Context, userID string) (*KYCVerification, error)
	StoreVerification(ctx context.Context, kyc *KYCVerification) error
	UpdateVerificationStatus(ctx context.Context, id, status, reviewerID, note string) error
	StoreDocument(ctx context.Context, doc *KYCDocument) error
	ListDocumentsByVerificationID(ctx context.Context, verificationID string) ([]KYCDocument, error)
}

type KYCUsecase interface {
	SubmitKYC(ctx context.Context, userID string, documents []KYCDocument) (*KYCStatus, error)
	GetKYCStatus(ctx context.Context, userID string) (*KYCStatus, error)
	ReviewKYC(ctx context.Context, userID, operator, status, note string) (*KYCStatus, error)
	IssueUploadToken(ctx context.Context, userID string) (map[string]interface{}, error)
}
