package repositories

import (
	"context"
	"database/sql"
	"fmt"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlTenantRepository struct {
	db *sql.DB
}

func NewTenantRepository(db *sql.DB) domain.TenantRepository {
	return &mysqlTenantRepository{db: db}
}

func (r *mysqlTenantRepository) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	policy := t.SecurityPolicyJSON
	if policy == "" {
		policy = `{}`
	}
	region := t.DataRegion
	if region == "" {
		region = "ap-southeast-1"
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenants (id, slug, name, status, data_region, tenant_authz_version, security_policy)
		VALUES (?, ?, ?, ?, ?, 1, ?)
	`, t.ID, t.Slug, t.Name, t.Status, region, policy)
	return err
}

func (r *mysqlTenantRepository) GetTenantByID(ctx context.Context, id string) (*domain.Tenant, error) {
	return r.scanTenant(getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, slug, name, status, data_region, tenant_authz_version, security_policy, created_at, updated_at
		FROM tenants WHERE id = ?
	`, id))
}

func (r *mysqlTenantRepository) GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error) {
	return r.scanTenant(getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, slug, name, status, data_region, tenant_authz_version, security_policy, created_at, updated_at
		FROM tenants WHERE slug = ?
	`, slug))
}

func (r *mysqlTenantRepository) scanTenant(row *sql.Row) (*domain.Tenant, error) {
	var t domain.Tenant
	err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Status, &t.DataRegion, &t.TenantAuthZVersion, &t.SecurityPolicyJSON, &t.CreatedAt, &t.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan tenant: %w", err)
	}
	return &t, nil
}

func (r *mysqlTenantRepository) UpdateSecurityPolicy(ctx context.Context, tenantID, policyJSON string) (int64, error) {
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		UPDATE tenants SET security_policy = ?, tenant_authz_version = tenant_authz_version + 1 WHERE id = ?
	`, policyJSON, tenantID); err != nil {
		return 0, err
	}
	var ver int64
	err := exec.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenantID).Scan(&ver)
	return ver, err
}

func (r *mysqlTenantRepository) UpdateTenantStatus(ctx context.Context, tenantID, status string) (int64, error) {
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		UPDATE tenants SET status = ?, tenant_authz_version = tenant_authz_version + 1 WHERE id = ?
	`, status, tenantID); err != nil {
		return 0, err
	}
	var ver int64
	err := exec.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenantID).Scan(&ver)
	return ver, err
}

func (r *mysqlTenantRepository) GetIDPConfig(ctx context.Context, tenantID, providerAlias string) (*domain.TenantIDPConfig, error) {
	var cfg domain.TenantIDPConfig
	var secret, jwks sql.NullString
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, provider_alias, protocol, issuer_url, client_id, client_secret_enc, jwks_uri, is_active, created_at, updated_at
		FROM tenant_idp_configs WHERE tenant_id = ? AND provider_alias = ? AND is_active = 1
	`, tenantID, providerAlias).Scan(
		&cfg.ID, &cfg.TenantID, &cfg.ProviderAlias, &cfg.Protocol, &cfg.IssuerURL,
		&cfg.ClientID, &secret, &jwks, &cfg.IsActive, &cfg.CreatedAt, &cfg.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.ClientSecretEnc = secret.String
	cfg.JWKSUri = jwks.String
	return &cfg, nil
}

func (r *mysqlTenantRepository) UpsertIDPConfig(ctx context.Context, cfg *domain.TenantIDPConfig) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenant_idp_configs (id, tenant_id, provider_alias, protocol, issuer_url, client_id, client_secret_enc, jwks_uri, is_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE issuer_url = VALUES(issuer_url), client_id = VALUES(client_id),
			client_secret_enc = VALUES(client_secret_enc), jwks_uri = VALUES(jwks_uri), is_active = VALUES(is_active)
	`, cfg.ID, cfg.TenantID, cfg.ProviderAlias, cfg.Protocol, cfg.IssuerURL, cfg.ClientID, cfg.ClientSecretEnc, cfg.JWKSUri, cfg.IsActive)
	return err
}

func (r *mysqlTenantRepository) CreateMembership(ctx context.Context, m *domain.TenantMembership) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenant_memberships (id, tenant_id, user_id, authz_version, status, department)
		VALUES (?, ?, ?, 1, ?, ?)
		ON DUPLICATE KEY UPDATE status = VALUES(status), department = VALUES(department)
	`, m.ID, m.TenantID, m.UserID, m.Status, m.Department)
	return err
}

func (r *mysqlTenantRepository) GetMembership(ctx context.Context, tenantID, userID string) (*domain.TenantMembership, error) {
	var m domain.TenantMembership
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, user_id, authz_version, status, department, created_at, updated_at
		FROM tenant_memberships WHERE tenant_id = ? AND user_id = ?
	`, tenantID, userID).Scan(&m.ID, &m.TenantID, &m.UserID, &m.AuthZVersion, &m.Status, &m.Department, &m.CreatedAt, &m.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *mysqlTenantRepository) BumpMembershipAuthZVersion(ctx context.Context, membershipID string) (int64, error) {
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ?`, membershipID); err != nil {
		return 0, err
	}
	var ver int64
	err := exec.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ?`, membershipID).Scan(&ver)
	return ver, err
}
