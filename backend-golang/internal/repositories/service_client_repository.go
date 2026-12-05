package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

type mysqlServiceClientRepository struct {
	db *sql.DB
}

func NewServiceClientRepository(db *sql.DB) domain.ServiceClientRepository {
	return &mysqlServiceClientRepository{db: db}
}

func (r *mysqlServiceClientRepository) Create(ctx context.Context, sc *domain.ServiceClient) error {
	log.Printf("[ALERT QUERY] INSERT into service_clients client: %s", sc.ClientID)
	scopesJSON, _ := json.Marshal(sc.AllowedScopes)
	var thumb, secHash sql.NullString
	if sc.MTLSCertThumbprint != "" {
		thumb = sql.NullString{String: sc.MTLSCertThumbprint, Valid: true}
	}
	if sc.SecretHashSecondary != "" {
		secHash = sql.NullString{String: sc.SecretHashSecondary, Valid: true}
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO service_clients (id, tenant_id, client_id, name, secret_hash_primary, secret_hash_secondary, mtls_cert_thumbprint, allowed_scopes, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sc.ID, sc.TenantID, sc.ClientID, sc.Name, sc.SecretHashPrimary, secHash, thumb, string(scopesJSON), sc.Status)
	return err
}

func (r *mysqlServiceClientRepository) GetByClientID(ctx context.Context, clientID string) (*domain.ServiceClient, error) {
	var sc domain.ServiceClient
	var secHash, thumb sql.NullString
	var scopesRaw string
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, client_id, name, secret_hash_primary, secret_hash_secondary, mtls_cert_thumbprint, allowed_scopes, status, created_at, updated_at
		FROM service_clients WHERE client_id = ?
	`, clientID).Scan(
		&sc.ID, &sc.TenantID, &sc.ClientID, &sc.Name, &sc.SecretHashPrimary, &secHash,
		&thumb, &scopesRaw, &sc.Status, &sc.CreatedAt, &sc.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sc.SecretHashSecondary = secHash.String
	sc.MTLSCertThumbprint = thumb.String
	_ = json.Unmarshal([]byte(scopesRaw), &sc.AllowedScopes)
	return &sc, nil
}

func (r *mysqlServiceClientRepository) ListByTenant(ctx context.Context, tenantID string) ([]domain.ServiceClient, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, tenant_id, client_id, name, secret_hash_primary, secret_hash_secondary, mtls_cert_thumbprint, allowed_scopes, status, created_at, updated_at
		FROM service_clients WHERE tenant_id = ? ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.ServiceClient, 0)
	for rows.Next() {
		var sc domain.ServiceClient
		var secHash, thumb sql.NullString
		var scopesRaw string
		if err := rows.Scan(
			&sc.ID, &sc.TenantID, &sc.ClientID, &sc.Name, &sc.SecretHashPrimary, &secHash,
			&thumb, &scopesRaw, &sc.Status, &sc.CreatedAt, &sc.UpdatedAt,
		); err == nil {
			sc.SecretHashSecondary = secHash.String
			sc.MTLSCertThumbprint = thumb.String
			_ = json.Unmarshal([]byte(scopesRaw), &sc.AllowedScopes)
			out = append(out, sc)
		}
	}
	return out, nil
}

func (r *mysqlServiceClientRepository) RotateSecret(ctx context.Context, clientID, newPrimaryHash string) error {
	log.Printf("[ALERT QUERY] UPDATE service_clients rotate secret for client: %s", clientID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE service_clients SET secret_hash_secondary = secret_hash_primary, secret_hash_primary = ? WHERE client_id = ?
	`, newPrimaryHash, clientID)
	return err
}

func (r *mysqlServiceClientRepository) Revoke(ctx context.Context, clientID string) error {
	log.Printf("[ALERT QUERY] UPDATE service_clients revoke client: %s", clientID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `UPDATE service_clients SET status = 'revoked' WHERE client_id = ?`, clientID)
	return err
}

func (r *mysqlServiceClientRepository) UpdateClient(ctx context.Context, clientID, name string, scopes []string, mtlsThumbprint string) error {
	log.Printf("[ALERT QUERY] UPDATE service_clients for client: %s", clientID)
	scopesJSON, _ := json.Marshal(scopes)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE service_clients
		SET name = COALESCE(NULLIF(?, ''), name),
		    allowed_scopes = COALESCE(?, allowed_scopes),
		    mtls_cert_thumbprint = COALESCE(NULLIF(?, ''), mtls_cert_thumbprint)
		WHERE client_id = ?
	`, name, nullableJSON(scopes, scopesJSON), mtlsThumbprint, clientID)
	return err
}

func (r *mysqlServiceClientRepository) Delete(ctx context.Context, clientID string) error {
	log.Printf("[ALERT QUERY] DELETE from service_clients client: %s", clientID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `DELETE FROM service_clients WHERE client_id = ?`, clientID)
	return err
}

func nullableJSON(scopes []string, raw []byte) any {
	if scopes == nil {
		return nil
	}
	return string(raw)
}
