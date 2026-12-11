package dto

type KYCDocumentDTO struct {
	ID            string `json:"id,omitempty"`
	DocType       string `json:"docType"`
	BucketStage   string `json:"bucketStage,omitempty"`
	UploadPending bool   `json:"uploadPending,omitempty"`
	FileName      string `json:"fileName,omitempty"`
	MimeType      string `json:"mimeType,omitempty"`
	FileSize      int64  `json:"fileSize,omitempty"`
	SHA256Hash    string `json:"sha256Hash,omitempty"`
	CreatedAt     string `json:"createdAt,omitempty"`
}

type KYCStatusResponse struct {
	UserID          string           `json:"userId"`
	Status          string           `json:"kycStatus"`
	IsHighRisk      bool             `json:"isHighRisk"`
	SubmittedAt     *string          `json:"submittedAt,omitempty"`
	ReviewedBy      *string          `json:"reviewedBy,omitempty"`
	CheckerID       *string          `json:"checkerId,omitempty"`
	ReviewedAt      *string          `json:"reviewedAt,omitempty"`
	Documents       []KYCDocumentDTO `json:"documents"`
	RejectionReason *string          `json:"rejectionReason,omitempty"`
}

type KYCReviewRequest struct {
	Operator string `json:"operator,omitempty"`
	Status   string `json:"status" validate:"required"`
	Note     string `json:"note"`
}

type KYCUploadURLRequest struct {
	DocType    string `json:"docType"`
	FileName   string `json:"fileName"`
	MimeType   string `json:"mimeType"`
	FileSize   int64  `json:"fileSize"`
	SHA256Hash string `json:"sha256Hash"`
}

type KYCEscalateRequest struct {
	Note string `json:"note"`
}

type KYCCheckerDecisionRequest struct {
	Status string `json:"status" validate:"required"`
	Note   string `json:"note"`
}
