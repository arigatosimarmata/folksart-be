package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const (
	kycVerifColumns = "id, user_id, status, confidence_score, reviewer_id, reviewer_note, submitted_at, reviewed_at"
	kycDocColumns   = "id, verification_id, doc_type, s3_key, file_name, mime_type, file_size, sha256_hash, created_at"
)

type mysqlKYCRepository struct {
	db *sql.DB
}

// NewKYCRepository initializes a MySQL-backed KYCRepository
func NewKYCRepository(db *sql.DB) domain.KYCRepository {
	return &mysqlKYCRepository{db: db}
}

func (r *mysqlKYCRepository) GetByUserID(ctx context.Context, userID string) (*domain.KYCVerification, error) {
	query := fmt.Sprintf("SELECT %s FROM kyc_verifications WHERE user_id = ? ORDER BY submitted_at DESC LIMIT 1", kycVerifColumns)
	var kyc domain.KYCVerification
	var reviewerID, reviewerNote sql.NullString
	var reviewedAt sql.NullTime

	err := r.db.QueryRowContext(ctx, query, userID).Scan(
		&kyc.ID, &kyc.UserID, &kyc.Status, &kyc.ConfidenceScore,
		&reviewerID, &reviewerNote, &kyc.SubmittedAt, &reviewedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get KYC verification: %w", err)
	}

	if reviewerID.Valid {
		kyc.ReviewerID = &reviewerID.String
	}
	if reviewerNote.Valid {
		kyc.ReviewerNote = &reviewerNote.String
	}
	if reviewedAt.Valid {
		kyc.ReviewedAt = &reviewedAt.Time
	}

	docs, _ := r.ListDocumentsByVerificationID(ctx, kyc.ID)
	kyc.Documents = docs

	return &kyc, nil
}

func (r *mysqlKYCRepository) StoreVerification(ctx context.Context, kyc *domain.KYCVerification) error {
	log.Printf("[ALERT QUERY] INSERT into kyc_verifications for user: %s (KYC ID: %s)", kyc.UserID, kyc.ID)
	query := `INSERT INTO kyc_verifications (id, user_id, status, confidence_score, reviewer_id, reviewer_note, submitted_at, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		kyc.ID, kyc.UserID, kyc.Status, kyc.ConfidenceScore,
		kyc.ReviewerID, kyc.ReviewerNote, kyc.SubmittedAt, kyc.ReviewedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store KYC verification: %w", err)
	}
	return nil
}

func (r *mysqlKYCRepository) UpdateVerificationStatus(ctx context.Context, id, status, reviewerID, note string) error {
	log.Printf("[ALERT QUERY] UPDATE kyc_verifications status to %s for verification ID: %s", status, id)
	query := `UPDATE kyc_verifications SET status = ?, reviewer_id = ?, reviewer_note = ?, reviewed_at = NOW() WHERE id = ?`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, status, reviewerID, note, id)
	if err != nil {
		return fmt.Errorf("failed to update KYC verification status: %w", err)
	}
	return nil
}

func (r *mysqlKYCRepository) StoreDocument(ctx context.Context, doc *domain.KYCDocument) error {
	log.Printf("[ALERT QUERY] INSERT into kyc_documents for verification: %s, file: %s", doc.VerificationID, doc.FileName)
	query := `INSERT INTO kyc_documents (id, verification_id, doc_type, s3_key, file_name, mime_type, file_size, sha256_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query,
		doc.ID, doc.VerificationID, doc.DocType, doc.S3Key,
		doc.FileName, doc.MimeType, doc.FileSize, doc.SHA256Hash, doc.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store KYC document: %w", err)
	}
	return nil
}

func (r *mysqlKYCRepository) ListDocumentsByVerificationID(ctx context.Context, verificationID string) ([]domain.KYCDocument, error) {
	query := fmt.Sprintf("SELECT %s FROM kyc_documents WHERE verification_id = ? ORDER BY created_at ASC", kycDocColumns)
	rows, err := r.db.QueryContext(ctx, query, verificationID)
	if err != nil {
		return nil, fmt.Errorf("failed to query KYC documents: %w", err)
	}
	defer rows.Close()

	docs := make([]domain.KYCDocument, 0)
	for rows.Next() {
		var doc domain.KYCDocument
		if err := rows.Scan(&doc.ID, &doc.VerificationID, &doc.DocType, &doc.S3Key, &doc.FileName, &doc.MimeType, &doc.FileSize, &doc.SHA256Hash, &doc.CreatedAt); err == nil {
			docs = append(docs, doc)
		}
	}
	return docs, nil
}
