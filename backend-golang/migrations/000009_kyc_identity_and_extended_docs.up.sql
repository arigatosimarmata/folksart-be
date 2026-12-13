-- 000009_kyc_identity_and_extended_docs.up.sql
ALTER TABLE kyc_verifications
    ADD COLUMN nik_blind_idx CHAR(64) NULL AFTER is_high_risk,
    ADD COLUMN identity_data_enc TEXT NULL AFTER nik_blind_idx,
    ADD COLUMN identity_dek_kms_ref VARCHAR(255) NULL AFTER identity_data_enc,
    ADD KEY idx_kyc_tenant_nik_blind (tenant_id, nik_blind_idx);

ALTER TABLE kyc_documents
    MODIFY COLUMN doc_type ENUM('KTP', 'PASSPORT', 'SELFIE', 'SELFIE_WITH_KTP', 'NPWP', 'SIM', 'KK', 'OTHER') NOT NULL;
