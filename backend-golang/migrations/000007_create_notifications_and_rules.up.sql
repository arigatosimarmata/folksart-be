-- 000007_create_notifications_and_rules.up.sql
-- Tenant-scoped security notification rules and user notification inbox records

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
