-- 000003_create_rbac_iga_and_kyc.down.sql
DROP TABLE IF EXISTS kyc_documents;
DROP TABLE IF EXISTS kyc_verifications;
DROP TABLE IF EXISTS access_review_items;
DROP TABLE IF EXISTS access_reviews;
DROP TABLE IF EXISTS access_request_approvals;
DROP TABLE IF EXISTS access_requests;
DROP TABLE IF EXISTS sod_rules;
DROP TABLE IF EXISTS iam_policies;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
