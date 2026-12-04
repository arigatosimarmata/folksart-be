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
