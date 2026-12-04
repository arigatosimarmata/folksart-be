-- 000004_create_audit_outbox_and_idempotency.down.sql
DROP TABLE IF EXISTS idempotency_keys;
DROP TABLE IF EXISTS outbox_events;
DROP TABLE IF EXISTS audit_batches;
DROP TABLE IF EXISTS audit_logs;
