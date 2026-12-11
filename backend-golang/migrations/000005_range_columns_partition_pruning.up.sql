-- 000005_range_columns_partition_pruning.up.sql
-- Convert user_sessions and audit_logs to RANGE COLUMNS(created_at) so MySQL 8+ prunes
-- range predicates (created_at >= ... AND created_at < ...) as well as equality joins
-- via session_token_index.session_created_at.

ALTER TABLE user_sessions
PARTITION BY RANGE COLUMNS(created_at) (
    PARTITION p2026_12 VALUES LESS THAN ('2027-01-01 00:00:00'),
    PARTITION p2027_01 VALUES LESS THAN ('2027-02-01 00:00:00'),
    PARTITION p_future VALUES LESS THAN (MAXVALUE)
);

ALTER TABLE audit_logs
PARTITION BY RANGE COLUMNS(created_at) (
    PARTITION p2026_12 VALUES LESS THAN ('2027-01-01 00:00:00'),
    PARTITION p2027_01 VALUES LESS THAN ('2027-02-01 00:00:00'),
    PARTITION p_future VALUES LESS THAN (MAXVALUE)
);
