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
PARTITION BY RANGE (UNIX_TIMESTAMP(created_at)) (
    PARTITION p2026_12 VALUES LESS THAN (UNIX_TIMESTAMP('2027-01-01 00:00:00')),
    PARTITION p2027_01 VALUES LESS THAN (UNIX_TIMESTAMP('2027-02-01 00:00:00')),
    PARTITION p_future VALUES LESS THAN MAXVALUE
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
    KEY idx_outbox_hol (status, next_retry_at, locked_until, aggregate_id, aggregate_seq)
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
