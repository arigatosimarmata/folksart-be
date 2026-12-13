-- 000009_kyc_identity_and_extended_docs.down.sql
ALTER TABLE kyc_documents
    MODIFY COLUMN doc_type ENUM('KTP', 'PASSPORT', 'SELFIE') NOT NULL;

ALTER TABLE kyc_verifications
    DROP INDEX idx_kyc_tenant_nik_blind,
    DROP COLUMN identity_dek_kms_ref,
    DROP COLUMN identity_data_enc,
    DROP COLUMN nik_blind_idx;
