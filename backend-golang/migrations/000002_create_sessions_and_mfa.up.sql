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
PARTITION BY RANGE (UNIX_TIMESTAMP(created_at)) (
    PARTITION p2026_12 VALUES LESS THAN (UNIX_TIMESTAMP('2027-01-01 00:00:00')),
    PARTITION p2027_01 VALUES LESS THAN (UNIX_TIMESTAMP('2027-02-01 00:00:00')),
    PARTITION p_future VALUES LESS THAN MAXVALUE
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
