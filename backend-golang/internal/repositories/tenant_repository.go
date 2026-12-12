package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlTenantRepository struct {
	db *sql.DB
}

func NewTenantRepository(db *sql.DB) domain.TenantRepository {
	return &mysqlTenantRepository{db: db}
}

func (r *mysqlTenantRepository) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	log.Printf("[ALERT QUERY] INSERT into tenants slug: %s", t.Slug)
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
	if err != nil {
		return wrapDuplicateEntry(err, "tenant slug already exists", "failed to create tenant")
	}
	return nil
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
	log.Printf("[ALERT QUERY] UPDATE tenants security_policy for tenant: %s", tenantID)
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
	log.Printf("[ALERT QUERY] UPDATE tenants status=%s for tenant: %s", status, tenantID)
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
	var secret, jwks, samlXML, scimHash, scimPrev, allowlist sql.NullString
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, provider_alias, protocol, issuer_url, client_id, client_secret_enc, jwks_uri,
		       saml_metadata_xml, scim_token_hash, scim_token_prev_hash, CAST(ip_allowlist AS CHAR), is_active, created_at, updated_at
		FROM tenant_idp_configs WHERE tenant_id = ? AND provider_alias = ? AND is_active = 1
	`, tenantID, providerAlias).Scan(
		&cfg.ID, &cfg.TenantID, &cfg.ProviderAlias, &cfg.Protocol, &cfg.IssuerURL,
		&cfg.ClientID, &secret, &jwks, &samlXML, &scimHash, &scimPrev, &allowlist, &cfg.IsActive, &cfg.CreatedAt, &cfg.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.ClientSecretEnc = secret.String
	cfg.JWKSUri = jwks.String
	cfg.SAMLMetadataXML = samlXML.String
	cfg.SCIMTokenHash = scimHash.String
	cfg.SCIMTokenPrevHash = scimPrev.String
	cfg.IPAllowlistJSON = allowlist.String
	return &cfg, nil
}

func (r *mysqlTenantRepository) UpsertIDPConfig(ctx context.Context, cfg *domain.TenantIDPConfig) error {
	log.Printf("[ALERT QUERY] UPSERT tenant_idp_configs tenant=%s alias=%s protocol=%s", cfg.TenantID, cfg.ProviderAlias, cfg.Protocol)
	proto := cfg.Protocol
	if proto == "" {
		proto = "oidc"
	}
	var samlXML, allowlist sql.NullString
	if cfg.SAMLMetadataXML != "" {
		samlXML = sql.NullString{String: cfg.SAMLMetadataXML, Valid: true}
	}
	if cfg.IPAllowlistJSON != "" {
		allowlist = sql.NullString{String: cfg.IPAllowlistJSON, Valid: true}
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenant_idp_configs (id, tenant_id, provider_alias, protocol, issuer_url, client_id, client_secret_enc, jwks_uri, saml_metadata_xml, ip_allowlist, is_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE protocol = VALUES(protocol), issuer_url = VALUES(issuer_url), client_id = VALUES(client_id),
			client_secret_enc = VALUES(client_secret_enc), jwks_uri = VALUES(jwks_uri),
			saml_metadata_xml = COALESCE(VALUES(saml_metadata_xml), saml_metadata_xml),
			ip_allowlist = COALESCE(VALUES(ip_allowlist), ip_allowlist),
			is_active = VALUES(is_active)
	`, cfg.ID, cfg.TenantID, cfg.ProviderAlias, proto, cfg.IssuerURL, cfg.ClientID, cfg.ClientSecretEnc, cfg.JWKSUri, samlXML, allowlist, cfg.IsActive)
	return err
}

func (r *mysqlTenantRepository) UpsertSCIMConfig(ctx context.Context, tenantID, providerAlias, newTokenHash, ipAllowlistJSON string) (*domain.TenantIDPConfig, error) {
	log.Printf("[ALERT QUERY] ROTATE SCIM token in tenant_idp_configs tenant=%s alias=%s", tenantID, providerAlias)
	if providerAlias == "" {
		providerAlias = "scim"
	}
	var allow sql.NullString
	if ipAllowlistJSON != "" {
		allow = sql.NullString{String: ipAllowlistJSON, Valid: true}
	}
	v7, _ := uuid.NewV7()
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO tenant_idp_configs (id, tenant_id, provider_alias, protocol, issuer_url, client_id, scim_token_hash, ip_allowlist, is_active)
		VALUES (?, ?, ?, 'oidc', 'scim://local', 'scim', ?, ?, 1)
		ON DUPLICATE KEY UPDATE
			scim_token_prev_hash = scim_token_hash,
			scim_token_hash = VALUES(scim_token_hash),
			ip_allowlist = COALESCE(VALUES(ip_allowlist), ip_allowlist),
			is_active = 1
	`, v7.String(), tenantID, providerAlias, newTokenHash, allow)
	if err != nil {
		return nil, err
	}
	return r.GetIDPConfig(ctx, tenantID, providerAlias)
}

func (r *mysqlTenantRepository) FindIDPConfigBySCIMTokenHash(ctx context.Context, tokenHash string) (*domain.TenantIDPConfig, error) {
	var cfg domain.TenantIDPConfig
	var scimHash, scimPrev, allowlist sql.NullString
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, provider_alias, protocol, issuer_url, client_id, scim_token_hash, scim_token_prev_hash, CAST(ip_allowlist AS CHAR), is_active, created_at, updated_at
		FROM tenant_idp_configs
		WHERE is_active = 1 AND (scim_token_hash = ? OR scim_token_prev_hash = ?)
		LIMIT 1
	`, tokenHash, tokenHash).Scan(
		&cfg.ID, &cfg.TenantID, &cfg.ProviderAlias, &cfg.Protocol, &cfg.IssuerURL, &cfg.ClientID,
		&scimHash, &scimPrev, &allowlist, &cfg.IsActive, &cfg.CreatedAt, &cfg.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.SCIMTokenHash = scimHash.String
	cfg.SCIMTokenPrevHash = scimPrev.String
	cfg.IPAllowlistJSON = allowlist.String
	return &cfg, nil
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

func (r *mysqlTenantRepository) UpdateMembershipStatusAndBumpEpoch(ctx context.Context, membershipID, status, department string) (int64, error) {
	log.Printf("[ALERT QUERY] UPDATE tenant_memberships status=%s id=%s", status, membershipID)
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		UPDATE tenant_memberships
		SET status = COALESCE(NULLIF(?, ''), status),
		    department = COALESCE(NULLIF(?, ''), department),
		    authz_version = authz_version + 1
		WHERE id = ?
	`, status, department, membershipID); err != nil {
		return 0, err
	}
	var ver int64
	err := exec.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ?`, membershipID).Scan(&ver)
	return ver, err
}

func (r *mysqlTenantRepository) UpdateTenantProfile(ctx context.Context, tenantID, name, dataRegion string) error {
	log.Printf("[ALERT QUERY] UPDATE tenants profile for tenant: %s", tenantID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE tenants SET name = COALESCE(NULLIF(?, ''), name), data_region = COALESCE(NULLIF(?, ''), data_region)
		WHERE id = ? AND status <> 'purging'
	`, name, dataRegion, tenantID)
	return err
}

func (r *mysqlTenantRepository) ListTenants(ctx context.Context, includePurging bool) ([]domain.Tenant, error) {
	query := `SELECT id, slug, name, status, data_region, tenant_authz_version, security_policy, created_at, updated_at FROM tenants`
	if !includePurging {
		query += ` WHERE status <> 'purging'`
	}
	query += ` ORDER BY created_at DESC LIMIT 200`
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Tenant, 0)
	for rows.Next() {
		var t domain.Tenant
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name, &t.Status, &t.DataRegion, &t.TenantAuthZVersion, &t.SecurityPolicyJSON, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
