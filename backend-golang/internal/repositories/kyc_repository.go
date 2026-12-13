package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

const (
	kycVerifColumns = "id, tenant_id, user_id, status, confidence_score, is_high_risk, nik_blind_idx, identity_data_enc, identity_dek_kms_ref, reviewer_id, checker_id, reviewer_note, submitted_at, reviewed_at"
	kycDocColumns   = "id, verification_id, doc_type, bucket_stage, s3_key, file_name, mime_type, file_size, sha256_hash, dek_kms_ref, created_at"
)

type mysqlKYCRepository struct {
	db *sql.DB
}

// NewKYCRepository initializes a MySQL-backed KYCRepository.
func NewKYCRepository(db *sql.DB) domain.KYCRepository {
	return &mysqlKYCRepository{db: db}
}

func (r *mysqlKYCRepository) GetLatestByTenantUser(ctx context.Context, tenantID, userID string) (*domain.KYCVerification, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf("SELECT %s FROM kyc_verifications WHERE tenant_id = ? AND user_id = ? ORDER BY submitted_at DESC LIMIT 1", kycVerifColumns)
	var kyc domain.KYCVerification
	var nikBlindIdx, identityDataEnc, identityDEKRef sql.NullString
	var reviewerID, checkerID, reviewerNote sql.NullString
	var reviewedAt sql.NullTime

	err := exec.QueryRowContext(ctx, query, tenantID, userID).Scan(
		&kyc.ID, &kyc.TenantID, &kyc.UserID, &kyc.Status, &kyc.ConfidenceScore, &kyc.IsHighRisk,
		&nikBlindIdx, &identityDataEnc, &identityDEKRef,
		&reviewerID, &checkerID, &reviewerNote, &kyc.SubmittedAt, &reviewedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get KYC verification: %w", err)
	}
	kyc.NIKBlindIdx = nikBlindIdx.String
	kyc.IdentityDataEnc = identityDataEnc.String
	kyc.IdentityDEKKMSRef = identityDEKRef.String

	if reviewerID.Valid {
		kyc.ReviewerID = &reviewerID.String
	}
	if checkerID.Valid {
		kyc.CheckerID = &checkerID.String
	}
	if reviewerNote.Valid {
		kyc.ReviewerNote = &reviewerNote.String
	}
	if reviewedAt.Valid {
		kyc.ReviewedAt = &reviewedAt.Time
	}

	docs, err := r.ListDocumentsByVerificationID(ctx, kyc.ID)
	if err != nil {
		return nil, err
	}
	kyc.Documents = docs
	return &kyc, nil
}

func (r *mysqlKYCRepository) StoreVerification(ctx context.Context, kyc *domain.KYCVerification) error {
	log.Printf("[ALERT QUERY] INSERT into kyc_verifications for tenant: %s user: %s (KYC ID: %s)", kyc.TenantID, kyc.UserID, kyc.ID)
	query := `INSERT INTO kyc_verifications (id, tenant_id, user_id, status, confidence_score, is_high_risk, nik_blind_idx, identity_data_enc, identity_dek_kms_ref, reviewer_id, checker_id, reviewer_note, submitted_at, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	exec := getTxOrDB(ctx, r.db)
	_, err := exec.ExecContext(ctx, query,
		kyc.ID, kyc.TenantID, kyc.UserID, kyc.Status, kyc.ConfidenceScore, kyc.IsHighRisk,
		nullableString(kyc.NIKBlindIdx), nullableString(kyc.IdentityDataEnc), nullableString(kyc.IdentityDEKKMSRef),
		kyc.ReviewerID, kyc.CheckerID, kyc.ReviewerNote, kyc.SubmittedAt.UTC(), kyc.ReviewedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to store KYC verification: %w", err)
	}
	return nil
}

func nullableString(v string) sql.NullString {
	if strings.TrimSpace(v) == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: v, Valid: true}
}

func (r *mysqlKYCRepository) UpdateVerificationStatusConditional(
	ctx context.Context,
	tenantID, verificationID, expectedStatus, newStatus, reviewerID, note string,
	reviewedAt time.Time,
) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE kyc_verifications status=%s WHERE id=%s tenant=%s expected=%s", newStatus, verificationID, tenantID, expectedStatus)
	query := `UPDATE kyc_verifications SET status = ?, reviewer_id = ?, reviewer_note = ?, reviewed_at = ? WHERE id = ? AND tenant_id = ? AND status = ?`

	exec := getTxOrDB(ctx, r.db)
	res, err := exec.ExecContext(ctx, query, newStatus, reviewerID, note, reviewedAt.UTC(), verificationID, tenantID, expectedStatus)
	if err != nil {
		return false, fmt.Errorf("failed to update KYC verification status: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read KYC update rows affected: %w", err)
	}
	return affected == 1, nil
}

func (r *mysqlKYCRepository) StoreDocument(ctx context.Context, doc *domain.KYCDocument) error {
	log.Printf("[ALERT QUERY] INSERT into kyc_documents id=%s verification=%s stage=%s", doc.ID, doc.VerificationID, doc.BucketStage)
	stage := doc.BucketStage
	if stage == "" {
		stage = "quarantine"
	}
	var dekRef sql.NullString
	if doc.DEKKMSRef != "" {
		dekRef = sql.NullString{String: doc.DEKKMSRef, Valid: true}
	}
	query := `INSERT INTO kyc_documents (id, verification_id, doc_type, bucket_stage, s3_key, file_name, mime_type, file_size, sha256_hash, dek_kms_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	exec := getTxOrDB(ctx, r.db)
	_, err := exec.ExecContext(ctx, query,
		doc.ID, doc.VerificationID, doc.DocType, stage, doc.S3Key,
		doc.FileName, doc.MimeType, doc.FileSize, doc.SHA256Hash, dekRef, doc.CreatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("failed to store KYC document: %w", err)
	}
	return nil
}

func (r *mysqlKYCRepository) ListDocumentsByVerificationID(ctx context.Context, verificationID string) ([]domain.KYCDocument, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf("SELECT %s FROM kyc_documents WHERE verification_id = ? ORDER BY created_at ASC", kycDocColumns)
	rows, err := exec.QueryContext(ctx, query, verificationID)
	if err != nil {
		return nil, fmt.Errorf("failed to query KYC documents: %w", err)
	}
	defer rows.Close()

	docs := make([]domain.KYCDocument, 0)
	for rows.Next() {
		var doc domain.KYCDocument
		var dekRef sql.NullString
		if err := rows.Scan(&doc.ID, &doc.VerificationID, &doc.DocType, &doc.BucketStage, &doc.S3Key, &doc.FileName, &doc.MimeType, &doc.FileSize, &doc.SHA256Hash, &dekRef, &doc.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan KYC document: %w", err)
		}
		doc.DEKKMSRef = dekRef.String
		docs = append(docs, doc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate KYC documents: %w", err)
	}
	return docs, rows.Close()
}

func (r *mysqlKYCRepository) UpdateUserKYCStatus(ctx context.Context, userID, status string) error {
	log.Printf("[ALERT QUERY] UPDATE iam_users kyc_status=%s for user: %s", status, userID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `UPDATE iam_users SET kyc_status = ? WHERE id = ?`, status, userID)
	if err != nil {
		return fmt.Errorf("failed to update user kyc_status: %w", err)
	}
	return nil
}

func (r *mysqlKYCRepository) GetDocumentByID(ctx context.Context, docID string) (*domain.KYCDocument, *domain.KYCVerification, error) {
	exec := getTxOrDB(ctx, r.db)
	var doc domain.KYCDocument
	var kyc domain.KYCVerification
	var dekRef, nikBlindIdx, identityDataEnc, identityDEKRef, reviewerID, checkerID, reviewerNote sql.NullString
	var reviewedAt sql.NullTime
	err := exec.QueryRowContext(ctx, `
		SELECT d.id, d.verification_id, d.doc_type, d.bucket_stage, d.s3_key, d.file_name, d.mime_type, d.file_size, d.sha256_hash, d.dek_kms_ref, d.created_at,
		       v.id, v.tenant_id, v.user_id, v.status, v.confidence_score, v.is_high_risk, v.nik_blind_idx, v.identity_data_enc, v.identity_dek_kms_ref, v.reviewer_id, v.checker_id, v.reviewer_note, v.submitted_at, v.reviewed_at
		FROM kyc_documents d
		INNER JOIN kyc_verifications v ON v.id = d.verification_id
		WHERE d.id = ?
		LIMIT 1
	`, docID).Scan(
		&doc.ID, &doc.VerificationID, &doc.DocType, &doc.BucketStage, &doc.S3Key, &doc.FileName, &doc.MimeType, &doc.FileSize, &doc.SHA256Hash, &dekRef, &doc.CreatedAt,
		&kyc.ID, &kyc.TenantID, &kyc.UserID, &kyc.Status, &kyc.ConfidenceScore, &kyc.IsHighRisk, &nikBlindIdx, &identityDataEnc, &identityDEKRef, &reviewerID, &checkerID, &reviewerNote, &kyc.SubmittedAt, &reviewedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get kyc document: %w", err)
	}
	doc.DEKKMSRef = dekRef.String
	kyc.NIKBlindIdx = nikBlindIdx.String
	kyc.IdentityDataEnc = identityDataEnc.String
	kyc.IdentityDEKKMSRef = identityDEKRef.String
	if reviewerID.Valid {
		kyc.ReviewerID = &reviewerID.String
	}
	if checkerID.Valid {
		kyc.CheckerID = &checkerID.String
	}
	if reviewerNote.Valid {
		kyc.ReviewerNote = &reviewerNote.String
	}
	if reviewedAt.Valid {
		kyc.ReviewedAt = &reviewedAt.Time
	}
	return &doc, &kyc, nil
}

func (r *mysqlKYCRepository) UpdateDocumentStage(ctx context.Context, docID, stage, s3Key, dekRef string) error {
	log.Printf("[ALERT QUERY] UPDATE kyc_documents id=%s bucket_stage=%s", docID, stage)
	var dek sql.NullString
	if dekRef != "" {
		dek = sql.NullString{String: dekRef, Valid: true}
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE kyc_documents SET bucket_stage = ?, s3_key = COALESCE(NULLIF(?, ''), s3_key), dek_kms_ref = ? WHERE id = ?
	`, stage, s3Key, dek, docID)
	return err
}

func (r *mysqlKYCRepository) MarkVerificationHighRisk(ctx context.Context, tenantID, verificationID, reviewerID, note string) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE kyc_verifications is_high_risk=1 id=%s tenant=%s", verificationID, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE kyc_verifications
		SET is_high_risk = 1, reviewer_id = ?, reviewer_note = ?
		WHERE id = ? AND tenant_id = ? AND status = 'Pending'
	`, reviewerID, note, verificationID, tenantID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlKYCRepository) ApproveHighRiskByChecker(ctx context.Context, tenantID, verificationID, checkerID, newStatus, note string, reviewedAt time.Time) (bool, error) {
	log.Printf("[ALERT QUERY] UPDATE kyc_verifications checker decision status=%s id=%s tenant=%s", newStatus, verificationID, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE kyc_verifications
		SET status = ?, checker_id = ?, reviewer_note = ?, reviewed_at = ?
		WHERE id = ? AND tenant_id = ? AND status = 'Pending' AND is_high_risk = 1 AND checker_id IS NULL
	`, newStatus, checkerID, note, reviewedAt.UTC(), verificationID, tenantID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlKYCRepository) UpsertVerificationIdentity(
	ctx context.Context,
	tenantID, verificationID, nikBlindIdx, identityEnc, dekRef string,
) error {
	log.Printf("[ALERT QUERY] UPDATE kyc_verifications identity_data_enc id=%s tenant=%s", verificationID, tenantID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE kyc_verifications
		SET nik_blind_idx = ?, identity_data_enc = ?, identity_dek_kms_ref = ?
		WHERE id = ? AND tenant_id = ? AND status = 'Pending'
	`, nikBlindIdx, identityEnc, dekRef, verificationID, tenantID)
	if err != nil {
		return fmt.Errorf("update kyc identity: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("read kyc identity rows affected: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: KYC verification is not pending", errs.ErrConflict)
	}
	return nil
}

func (r *mysqlKYCRepository) ExistsActiveNIKForOtherUser(ctx context.Context, tenantID, nikBlindIdx, excludeUserID string) (bool, error) {
	var exists int
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM kyc_verifications
			WHERE tenant_id = ? AND nik_blind_idx = ? AND user_id <> ? AND status IN ('Pending', 'Verified')
		)
	`, tenantID, nikBlindIdx, excludeUserID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check NIK uniqueness: %w", err)
	}
	return exists == 1, nil
}

func (r *mysqlKYCRepository) ListVerificationsByTenant(
	ctx context.Context,
	tenantID, status string,
	limit, offset int,
) ([]domain.KYCVerification, int, error) {
	exec := getTxOrDB(ctx, r.db)
	args := []any{tenantID}
	where := "WHERE tenant_id = ?"
	if strings.TrimSpace(status) != "" {
		where += " AND status = ?"
		args = append(args, strings.TrimSpace(status))
	}

	var total int
	if err := exec.QueryRowContext(ctx, "SELECT COUNT(*) FROM kyc_verifications "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count KYC verifications: %w", err)
	}

	queryArgs := append(append([]any{}, args...), limit, offset)
	query := fmt.Sprintf("SELECT %s FROM kyc_verifications %s ORDER BY submitted_at DESC LIMIT ? OFFSET ?", kycVerifColumns, where)
	rows, err := exec.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list KYC verifications: %w", err)
	}
	defer rows.Close()

	verifs := make([]domain.KYCVerification, 0)
	for rows.Next() {
		var kyc domain.KYCVerification
		var nikBlindIdx, identityDataEnc, identityDEKRef, reviewerID, checkerID, reviewerNote sql.NullString
		var reviewedAt sql.NullTime
		if err := rows.Scan(
			&kyc.ID, &kyc.TenantID, &kyc.UserID, &kyc.Status, &kyc.ConfidenceScore, &kyc.IsHighRisk,
			&nikBlindIdx, &identityDataEnc, &identityDEKRef,
			&reviewerID, &checkerID, &reviewerNote, &kyc.SubmittedAt, &reviewedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("scan KYC verification row: %w", err)
		}
		kyc.NIKBlindIdx = nikBlindIdx.String
		kyc.IdentityDataEnc = identityDataEnc.String
		kyc.IdentityDEKKMSRef = identityDEKRef.String
		if reviewerID.Valid {
			kyc.ReviewerID = &reviewerID.String
		}
		if checkerID.Valid {
			kyc.CheckerID = &checkerID.String
		}
		if reviewerNote.Valid {
			kyc.ReviewerNote = &reviewerNote.String
		}
		if reviewedAt.Valid {
			kyc.ReviewedAt = &reviewedAt.Time
		}
		verifs = append(verifs, kyc)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate KYC verifications: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	for i := range verifs {
		docs, err := r.ListDocumentsByVerificationID(ctx, verifs[i].ID)
		if err != nil {
			return nil, 0, err
		}
		verifs[i].Documents = docs
	}
	return verifs, total, nil
}
