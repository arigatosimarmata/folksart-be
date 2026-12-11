ALTER TABLE outbox_events ADD INDEX idx_outbox_type_pending (event_type, status, next_retry_at, id);
