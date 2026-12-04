-- 000002_create_sessions_and_mfa.down.sql
DROP TABLE IF EXISTS break_glass_sessions;
DROP TABLE IF EXISTS support_recovery_requests;
DROP TABLE IF EXISTS credential_verifications;
DROP TABLE IF EXISTS password_history;
DROP TABLE IF EXISTS user_mfa_methods;
DROP TABLE IF EXISTS session_token_index;
DROP TABLE IF EXISTS user_sessions;
