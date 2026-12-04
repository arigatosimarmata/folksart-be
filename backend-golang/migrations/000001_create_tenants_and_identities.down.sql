-- 000001_create_tenants_and_identities.down.sql
DROP TABLE IF EXISTS tenant_memberships;
DROP TABLE IF EXISTS user_consents;
DROP TABLE IF EXISTS pending_registrations;
DROP TABLE IF EXISTS iam_users;
DROP TABLE IF EXISTS service_clients;
DROP TABLE IF EXISTS tenant_idp_configs;
DROP TABLE IF EXISTS tenants;
