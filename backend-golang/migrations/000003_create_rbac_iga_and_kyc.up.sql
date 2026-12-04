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
    reviewer_id CHAR(36) NULL,
    checker_id CHAR(36) NULL,
    reviewer_note TEXT NULL,
    submitted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    reviewed_at DATETIME(6) NULL,
    KEY idx_kyc_tenant_user_status (tenant_id, user_id, status),
    CONSTRAINT fk_kyc_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    CONSTRAINT fk_kyc_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS kyc_documents (
    id CHAR(36) NOT NULL PRIMARY KEY,
    verification_id CHAR(36) NOT NULL,
    doc_type ENUM('KTP', 'PASSPORT', 'SELFIE') NOT NULL,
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
