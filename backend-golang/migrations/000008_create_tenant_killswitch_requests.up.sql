-- 000008_create_tenant_killswitch_requests.up.sql
CREATE TABLE IF NOT EXISTS tenant_killswitch_requests (
    id CHAR(36) NOT NULL PRIMARY KEY,
    tenant_id CHAR(36) NOT NULL,
    scope ENUM('session_only', 'full_tenant') NOT NULL DEFAULT 'session_only',
    reason TEXT NOT NULL,
    emergency TINYINT(1) NOT NULL DEFAULT 0,
    initiator_id CHAR(36) NOT NULL,
    approver_id CHAR(36) NULL,
    status ENUM('pending', 'executed', 'rejected') NOT NULL DEFAULT 'pending',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    executed_at DATETIME(6) NULL,
    KEY idx_ks_tenant_status (tenant_id, status),
    CONSTRAINT fk_ks_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
