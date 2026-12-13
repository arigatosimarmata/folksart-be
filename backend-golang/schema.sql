-- 000001_create_tenants_and_identities.up.sql
-- FolksArt IAM Identity Governance Suite - MySQL 8.0+ Physical Schema (Tenants, Workload, & Identities)

CREATE TABLE IF NOT EXISTS tenants (
    id CHAR(36) NOT NULL PRIMARY KEY,
    slug VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    status ENUM('active', 'suspended', 'purging') NOT NULL DEFAULT 'active',
    data_region VARCHAR(32) NOT NULL DEFAULT 'ap-southeast-1',
    tenant_authz_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    security_policy JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    KEY idx_tenants_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS tenant_idp_configs (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    provider_alias VARCHAR(64) NOT NULL,
    protocol ENUM('oidc', 'saml') NOT NULL DEFAULT 'oidc',
    issuer_url VARCHAR(512) NOT NULL,
    client_id VARCHAR(255) NOT NULL,
    client_secret_enc TEXT NULL,
    jwks_uri VARCHAR(512) NULL,
    saml_metadata_xml MEDIUMTEXT NULL,
    scim_token_hash CHAR(64) NULL,
    scim_token_prev_hash CHAR(64) NULL,
    ip_allowlist JSON NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_idp_tenant_alias (tenant_id, provider_alias),
    CONSTRAINT fk_idp_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS service_clients (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    client_id VARCHAR(128) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    secret_hash_primary CHAR(64) NOT NULL,
    secret_hash_secondary CHAR(64) NULL,
    mtls_cert_thumbprint VARCHAR(128) NULL,
    allowed_scopes JSON NOT NULL,
    status ENUM('active', 'revoked') NOT NULL DEFAULT 'active',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    KEY idx_service_clients_tenant (tenant_id, status),
    CONSTRAINT fk_sc_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS iam_users (
    id CHAR(36) NOT NULL PRIMARY KEY,
    default_tenant_id CHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    username VARCHAR(64) NOT NULL UNIQUE,
    email_blind_idx CHAR(64) NOT NULL UNIQUE,
    phone_blind_idx CHAR(64) NULL UNIQUE,
    email_enc TEXT NOT NULL,
    phone_enc TEXT NULL,
    password_hash VARCHAR(255) NULL COMMENT 'NULL for workforce accounts authenticated via Enterprise IdP',
    user_type ENUM('workforce', 'customer') NOT NULL DEFAULT 'customer',
    status ENUM('Active', 'Banned', 'Suspended', 'Deactivated', 'Closed') NOT NULL DEFAULT 'Active',
    kyc_status ENUM('Pending', 'Verified', 'Failed', 'Suspicious', 'Rejected_Infected') NOT NULL DEFAULT 'Pending',
    department VARCHAR(100) NOT NULL DEFAULT 'External',
    wallet_ref VARCHAR(128) NULL,
    user_dek_kms_ref VARCHAR(255) NOT NULL,
    user_dek_erased_at DATETIME(6) NULL,
    mfa_enabled TINYINT(1) NOT NULL DEFAULT 0,
    risk_score INT NOT NULL DEFAULT 0,
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME(6) NULL,
    cooling_off_until DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    KEY idx_users_tenant_type (default_tenant_id, user_type, status),
    KEY idx_users_kyc_status (kyc_status),
    CONSTRAINT fk_users_default_tenant FOREIGN KEY (default_tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS pending_registrations (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    normalized_contact VARCHAR(160) NOT NULL,
    contact_blind_idx CHAR(64) NOT NULL,
    channel ENUM('email', 'phone') NOT NULL,
    otp_hash CHAR(64) NOT NULL,
    device_id VARCHAR(128) NOT NULL,
    payload_enc TEXT NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    expires_at DATETIME(6) NOT NULL,
    verified_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_pending_tenant_contact (tenant_id, normalized_contact),
    KEY idx_pending_blind_idx (contact_blind_idx),
    KEY idx_pending_expires (expires_at),
    CONSTRAINT fk_pending_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS user_consents (
    id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    policy_type ENUM('tos', 'privacy', 'kyc', 'arthapay') NOT NULL,
    policy_version VARCHAR(32) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    accepted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_consents_user_policy (user_id, policy_type, accepted_at),
    CONSTRAINT fk_consents_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS tenant_memberships (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    user_id CHAR(36) NOT NULL,
    authz_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    status ENUM('active', 'suspended', 'offboarded') NOT NULL DEFAULT 'active',
    department VARCHAR(100) NOT NULL DEFAULT 'External',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_membership_tenant_user (tenant_id, user_id),
    KEY idx_membership_user (user_id, status),
    CONSTRAINT fk_tm_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_tm_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- 000002_create_sessions_and_mfa.up.sql
-- Partitioned user_sessions (composite PK (id, created_at), NO physical FKs) + session_token_index + MFA/Recovery

CREATE TABLE IF NOT EXISTS user_sessions (
    id CHAR(36) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    tenant_id CHAR(36) NOT NULL,
    user_id CHAR(36) NOT NULL,
    actor_type ENUM('workforce', 'customer') NOT NULL,
    family_id CHAR(36) NOT NULL,
    device_id VARCHAR(128) NOT NULL,
    device_name VARCHAR(128) NOT NULL,
    device_type ENUM('web', 'android', 'ios', 'desktop') NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    access_token_hash CHAR(64) NOT NULL,
    refresh_token_hash CHAR(64) NOT NULL,
    mfa_verified_at DATETIME(6) NULL,
    rotated_at DATETIME(6) NULL,
    is_consumed TINYINT(1) NOT NULL DEFAULT 0,
    is_revoked TINYINT(1) NOT NULL DEFAULT 0,
    idle_expires_at DATETIME(6) NOT NULL,
    last_active_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    PRIMARY KEY (id, created_at),
    KEY idx_sessions_user_active (user_id, is_revoked, expires_at),
    KEY idx_sessions_user_device (user_id, device_id, is_revoked),
    KEY idx_sessions_family (family_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
PARTITION BY RANGE COLUMNS(created_at) (
    PARTITION p2026_12 VALUES LESS THAN ('2027-01-01 00:00:00'),
    PARTITION p2027_01 VALUES LESS THAN ('2027-02-01 00:00:00'),
    PARTITION p_future VALUES LESS THAN (MAXVALUE)
);

CREATE TABLE IF NOT EXISTS session_token_index (
    token_hash CHAR(64) NOT NULL PRIMARY KEY,
    session_id CHAR(36) NOT NULL,
    session_created_at DATETIME(6) NOT NULL COMMENT 'Required for partition pruning on user_sessions',
    token_kind ENUM('access', 'refresh', 'limited_revoke') NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    KEY idx_sti_session (session_id),
    KEY idx_sti_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS user_mfa_methods (
    id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    method_type ENUM('totp', 'webauthn', 'recovery_code') NOT NULL,
    secret_enc TEXT NULL,
    last_totp_step BIGINT NOT NULL DEFAULT 0,
    webauthn_credential_id VARCHAR(255) NULL,
    webauthn_public_key BLOB NULL,
    webauthn_sign_counter BIGINT UNSIGNED NOT NULL DEFAULT 0,
    recovery_code_hash CHAR(64) NULL,
    is_verified TINYINT(1) NOT NULL DEFAULT 0,
    used_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_mfa_user_type (user_id, method_type),
    CONSTRAINT fk_mfa_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS password_history (
    id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_pwd_history_user_time (user_id, created_at),
    CONSTRAINT fk_pwd_hist_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS credential_verifications (
    id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    purpose ENUM('password_reset', 'contact_change_email', 'contact_change_phone') NOT NULL,
    target_contact_enc TEXT NULL,
    target_blind_idx CHAR(64) NULL,
    otp_hash CHAR(64) NOT NULL,
    attempt_count INT NOT NULL DEFAULT 0,
    expires_at DATETIME(6) NOT NULL,
    consumed_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_cred_verif_user_purpose (user_id, purpose, expires_at),
    CONSTRAINT fk_cred_verif_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS support_recovery_requests (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    target_user_id CHAR(36) NOT NULL,
    maker_admin_id CHAR(36) NOT NULL,
    checker_admin_id CHAR(36) NULL,
    evidence_ref VARCHAR(255) NOT NULL,
    reason TEXT NOT NULL,
    status ENUM('pending', 'approved', 'rejected') NOT NULL DEFAULT 'pending',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    decided_at DATETIME(6) NULL,
    KEY idx_recovery_tenant_status (tenant_id, status),
    CONSTRAINT fk_recovery_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_recovery_user FOREIGN KEY (target_user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS break_glass_sessions (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    custodian_a_id CHAR(36) NOT NULL,
    custodian_b_id CHAR(36) NOT NULL,
    reason TEXT NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_break_glass_tenant_exp (tenant_id, expires_at),
    CONSTRAINT fk_bg_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- 000003_create_rbac_iga_and_kyc.up.sql
-- Authorization (RBAC, CEL Policies, SoD), IGA (JIT Access Requests & Reviews), and KYC Storage Metadata

CREATE TABLE IF NOT EXISTS roles (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    name VARCHAR(64) NOT NULL,
    display_name VARCHAR(128) NOT NULL,
    description TEXT NULL,
    actor_type ENUM('customer', 'workforce') NOT NULL DEFAULT 'workforce',
    role_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    is_privileged TINYINT(1) NOT NULL DEFAULT 0,
    is_system TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_roles_tenant_name (tenant_id, name),
    CONSTRAINT fk_roles_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS permissions (
    id CHAR(36) NOT NULL PRIMARY KEY,
    code VARCHAR(128) NOT NULL UNIQUE,
    resource VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    description TEXT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_perm_resource_action (resource, action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id CHAR(36) NOT NULL,
    permission_id CHAR(36) NOT NULL,
    assigned_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_rp_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS user_roles (
    id CHAR(36) NOT NULL PRIMARY KEY,
    membership_id CHAR(36) NOT NULL,
    role_id CHAR(36) NOT NULL,
    source ENUM('direct', 'jit', 'scim') NOT NULL DEFAULT 'direct',
    assigned_by CHAR(36) NOT NULL,
    expires_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_user_roles_member_role_source (membership_id, role_id, source),
    KEY idx_user_roles_expires (expires_at),
    CONSTRAINT fk_ur_membership FOREIGN KEY (membership_id) REFERENCES tenant_memberships(id) ON DELETE CASCADE,
    CONSTRAINT fk_ur_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS iam_policies (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT NULL,
    effect ENUM('allow', 'deny') NOT NULL DEFAULT 'deny',
    resource_pattern VARCHAR(128) NOT NULL,
    action_pattern VARCHAR(64) NOT NULL,
    cel_expression TEXT NOT NULL,
    enforcement_mode ENUM('dry_run', 'enforced') NOT NULL DEFAULT 'dry_run',
    priority INT NOT NULL DEFAULT 10,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_policies_tenant_name (tenant_id, name),
    KEY idx_policies_tenant_active (tenant_id, is_active, enforcement_mode),
    CONSTRAINT fk_policies_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS sod_rules (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    rule_code VARCHAR(32) NOT NULL,
    role_a_id CHAR(36) NOT NULL,
    role_b_id CHAR(36) NOT NULL,
    enforcement_mode ENUM('block', 'require_security_approval') NOT NULL DEFAULT 'block',
    reason TEXT NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_sod_ordered_pair (tenant_id, role_a_id, role_b_id),
    CONSTRAINT fk_sod_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_sod_role_a FOREIGN KEY (role_a_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT fk_sod_role_b FOREIGN KEY (role_b_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS access_requests (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    requester_membership_id CHAR(36) NOT NULL,
    role_id CHAR(36) NOT NULL,
    delegate_approver_id CHAR(36) NULL,
    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    duration_hours INT NOT NULL DEFAULT 4,
    status ENUM('pending', 'approved', 'rejected', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
    current_step ENUM('l1_manager', 'l2_security', 'completed') NOT NULL DEFAULT 'l1_manager',
    requested_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    expires_at DATETIME(6) NULL,
    finalized_at DATETIME(6) NULL,
    KEY idx_ar_tenant_status_exp (tenant_id, status, expires_at),
    CONSTRAINT fk_ar_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_ar_membership FOREIGN KEY (requester_membership_id) REFERENCES tenant_memberships(id) ON DELETE CASCADE,
    CONSTRAINT fk_ar_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS access_request_approvals (
    id CHAR(36) NOT NULL PRIMARY KEY,
    request_id CHAR(36) NOT NULL,
    approver_id CHAR(36) NOT NULL,
    step_name ENUM('l1_manager', 'l2_security') NOT NULL,
    decision ENUM('approved', 'rejected') NOT NULL,
    note TEXT NULL,
    reviewed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_approvals_request (request_id),
    CONSTRAINT fk_ara_request FOREIGN KEY (request_id) REFERENCES access_requests(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS access_reviews (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    status ENUM('open', 'completed', 'cancelled') NOT NULL DEFAULT 'open',
    due_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_reviews_tenant_status_due (tenant_id, status, due_at),
    CONSTRAINT fk_reviews_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS access_review_items (
    id CHAR(36) NOT NULL PRIMARY KEY,
    review_id CHAR(36) NOT NULL,
    membership_id CHAR(36) NOT NULL,
    role_id CHAR(36) NOT NULL,
    reviewer_id CHAR(36) NULL,
    decision ENUM('pending', 'keep', 'revoke') NOT NULL DEFAULT 'pending',
    decided_at DATETIME(6) NULL,
    KEY idx_review_items_review (review_id, decision),
    CONSTRAINT fk_ari_review FOREIGN KEY (review_id) REFERENCES access_reviews(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS kyc_verifications (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    user_id CHAR(36) NOT NULL,
    status ENUM('Pending', 'Verified', 'Failed', 'Suspicious', 'Rejected_Infected') NOT NULL DEFAULT 'Pending',
    confidence_score INT NOT NULL DEFAULT 0,
    is_high_risk TINYINT(1) NOT NULL DEFAULT 0,
    nik_blind_idx CHAR(64) NULL,
    identity_data_enc TEXT NULL,
    identity_dek_kms_ref VARCHAR(255) NULL,
    reviewer_id CHAR(36) NULL,
    checker_id CHAR(36) NULL,
    reviewer_note TEXT NULL,
    submitted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    reviewed_at DATETIME(6) NULL,
    KEY idx_kyc_tenant_user_status (tenant_id, user_id, status),
    KEY idx_kyc_tenant_nik_blind (tenant_id, nik_blind_idx),
    CONSTRAINT fk_kyc_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_kyc_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS kyc_documents (
    id CHAR(36) NOT NULL PRIMARY KEY,
    verification_id CHAR(36) NOT NULL,
    doc_type ENUM('KTP', 'PASSPORT', 'SELFIE', 'SELFIE_WITH_KTP', 'NPWP', 'SIM', 'KK', 'OTHER') NOT NULL,
    bucket_stage ENUM('quarantine', 'clean', 'deleted') NOT NULL DEFAULT 'quarantine',
    s3_key VARCHAR(255) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    mime_type VARCHAR(100) NOT NULL,
    file_size BIGINT NOT NULL DEFAULT 0,
    sha256_hash CHAR(64) NOT NULL,
    dek_kms_ref VARCHAR(255) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_kyc_docs_verif (verification_id),
    CONSTRAINT fk_kyc_docs_verif FOREIGN KEY (verification_id) REFERENCES kyc_verifications(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- 000004_create_audit_outbox_and_idempotency.up.sql
-- Partitioned audit_logs (composite PK (id, created_at), NO physical FKs), audit_batches, outbox_events, idempotency_keys

CREATE TABLE IF NOT EXISTS audit_logs (
    id CHAR(36) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    partition_seq BIGINT UNSIGNED NOT NULL,
    record_hash CHAR(64) NOT NULL COMMENT 'Chained per-record SHA-256 on insert',
    trace_id VARCHAR(64) NOT NULL,
    outcome ENUM('success', 'denied', 'error') NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    tenant_id CHAR(36) NOT NULL,
    actor_id CHAR(36) NOT NULL,
    action VARCHAR(128) NOT NULL,
    target_resource VARCHAR(255) NOT NULL,
    severity ENUM('INFO', 'WARN', 'CRITICAL') NOT NULL,
    redacted_payload JSON NOT NULL,
    PRIMARY KEY (id, created_at),
    UNIQUE KEY uk_audit_partition_seq (partition_seq, created_at),
    KEY idx_audit_tenant_time (tenant_id, created_at),
    KEY idx_audit_actor_time (actor_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
PARTITION BY RANGE COLUMNS(created_at) (
    PARTITION p2026_12 VALUES LESS THAN ('2027-01-01 00:00:00'),
    PARTITION p2027_01 VALUES LESS THAN ('2027-02-01 00:00:00'),
    PARTITION p_future VALUES LESS THAN (MAXVALUE)
);

CREATE TABLE IF NOT EXISTS audit_batches (
    batch_id CHAR(64) NOT NULL PRIMARY KEY COMMENT 'Deterministic hash(partition_key, seq_start, seq_end)',
    partition_key VARCHAR(16) NOT NULL,
    seq_start BIGINT UNSIGNED NOT NULL,
    seq_end BIGINT UNSIGNED NOT NULL,
    prev_batch_hash CHAR(64) NOT NULL,
    merkle_root CHAR(64) NOT NULL,
    kms_signature TEXT NOT NULL,
    worm_object_key VARCHAR(255) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_batch_range (partition_key, seq_start, seq_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS outbox_events (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    aggregate_id CHAR(36) NOT NULL,
    aggregate_seq BIGINT UNSIGNED NOT NULL,
    event_type VARCHAR(96) NOT NULL,
    idempotency_key VARCHAR(160) NOT NULL,
    payload JSON NOT NULL COMMENT 'Must never store plaintext OTP or reset token',
    status ENUM('pending', 'processing', 'sent', 'dlq') NOT NULL DEFAULT 'pending',
    locked_by VARCHAR(64) NULL,
    locked_until DATETIME(6) NULL,
    retry_count INT UNSIGNED NOT NULL DEFAULT 0,
    next_retry_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_outbox_idemp (idempotency_key),
    UNIQUE KEY uk_outbox_agg_seq (aggregate_id, aggregate_seq),
    KEY idx_outbox_hol (status, next_retry_at, locked_until, aggregate_id, aggregate_seq),
    KEY idx_outbox_type_pending (event_type, status, next_retry_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope VARCHAR(255) NOT NULL,
    idem_key VARCHAR(128) NOT NULL,
    request_hash CHAR(64) NOT NULL,
    status ENUM('IN_PROGRESS', 'COMPLETED') NOT NULL DEFAULT 'IN_PROGRESS',
    response_code INT NULL,
    response_body JSON NULL,
    locked_until DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (scope, idem_key),
    KEY idx_idem_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS notification_rules (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    event_type VARCHAR(96) NOT NULL,
    severity ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL DEFAULT 'Medium',
    primary_channel ENUM('EMAIL', 'SMS', 'WEBHOOK', 'IN_APP') NOT NULL DEFAULT 'EMAIL',
    fallback_channel VARCHAR(32) NULL,
    recipient_template VARCHAR(255) NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uk_notif_rule_tenant_event (tenant_id, event_type),
    KEY idx_notif_rule_tenant_active (tenant_id, is_active),
    CONSTRAINT fk_notif_rule_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS notifications (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    rule_id CHAR(36) NULL,
    user_id CHAR(36) NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    channel VARCHAR(32) NOT NULL DEFAULT 'IN_APP',
    severity ENUM('Low', 'Medium', 'High', 'Critical') NOT NULL DEFAULT 'Medium',
    status ENUM('QUEUED', 'SENT', 'FAILED', 'READ') NOT NULL DEFAULT 'SENT',
    read_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    KEY idx_notif_tenant_user_created (tenant_id, user_id, created_at),
    CONSTRAINT fk_notif_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_notif_rule FOREIGN KEY (rule_id) REFERENCES notification_rules(id) ON DELETE SET NULL,
    CONSTRAINT fk_notif_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
