package repositories

import (
	"context"
	"database/sql"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
)

type mysqlCredentialRepository struct {
	db *sql.DB
}

func NewCredentialRepository(db *sql.DB) domain.CredentialRepository {
	return &mysqlCredentialRepository{db: db}
}

func (r *mysqlCredentialRepository) CreatePendingRegistration(ctx context.Context, reg *domain.PendingRegistration) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO pending_registrations (
			id, tenant_id, normalized_contact, contact_blind_idx, channel,
			otp_hash, device_id, payload_enc, attempt_count, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, reg.ID, reg.TenantID, reg.NormalizedContact, reg.ContactBlindIdx, reg.Channel,
		reg.OTPHash, reg.DeviceID, reg.PayloadEnc, reg.AttemptCount, reg.ExpiresAt.UTC(), reg.CreatedAt.UTC())
	return err
}

func (r *mysqlCredentialRepository) GetLatestPendingRegistration(ctx context.Context, tenantID, blindIdx string) (*domain.PendingRegistration, error) {
	var reg domain.PendingRegistration
	var verifiedAt sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, normalized_contact, contact_blind_idx, channel,
			otp_hash, device_id, payload_enc, attempt_count, expires_at, verified_at, created_at
		FROM pending_registrations
		WHERE tenant_id = ? AND contact_blind_idx = ? AND verified_at IS NULL
		ORDER BY created_at DESC LIMIT 1
	`, tenantID, blindIdx).Scan(
		&reg.ID, &reg.TenantID, &reg.NormalizedContact, &reg.ContactBlindIdx, &reg.Channel,
		&reg.OTPHash, &reg.DeviceID, &reg.PayloadEnc, &reg.AttemptCount, &reg.ExpiresAt, &verifiedAt, &reg.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if verifiedAt.Valid {
		reg.VerifiedAt = &verifiedAt.Time
	}
	return &reg, nil
}

func (r *mysqlCredentialRepository) MarkPendingRegistrationVerified(ctx context.Context, id string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE pending_registrations SET verified_at = UTC_TIMESTAMP(6) WHERE id = ? AND verified_at IS NULL
	`, id)
	return err
}

func (r *mysqlCredentialRepository) IncrementPendingAttempts(ctx context.Context, id string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE pending_registrations SET attempt_count = attempt_count + 1 WHERE id = ?
	`, id)
	return err
}

func (r *mysqlCredentialRepository) RecordConsents(ctx context.Context, consents []domain.UserConsent) error {
	exec := getTxOrDB(ctx, r.db)
	for _, c := range consents {
		id := c.ID
		if id == "" {
			v7, _ := uuid.NewV7()
			id = v7.String()
		}
		at := c.AcceptedAt
		if at.IsZero() {
			at = time.Now().UTC()
		}
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO user_consents (id, user_id, policy_type, policy_version, ip_address, accepted_at)
			VALUES (?, ?, ?, ?, ?, ?)
		`, id, c.UserID, c.PolicyType, c.PolicyVersion, c.IPAddress, at.UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (r *mysqlCredentialRepository) UpsertTOTPMethod(ctx context.Context, m *domain.UserMFAMethod) error {
	exec := getTxOrDB(ctx, r.db)
	_, err := exec.ExecContext(ctx, `
		DELETE FROM user_mfa_methods WHERE user_id = ? AND method_type = 'totp' AND is_verified = 0
	`, m.UserID)
	if err != nil {
		return err
	}
	_, err = exec.ExecContext(ctx, `
		INSERT INTO user_mfa_methods (id, user_id, method_type, secret_enc, last_totp_step, is_verified, created_at)
		VALUES (?, ?, 'totp', ?, ?, ?, ?)
	`, m.ID, m.UserID, m.SecretEnc, m.LastTOTPStep, m.IsVerified, m.CreatedAt.UTC())
	return err
}

func (r *mysqlCredentialRepository) GetTOTPMethod(ctx context.Context, userID string) (*domain.UserMFAMethod, error) {
	var m domain.UserMFAMethod
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, user_id, method_type, secret_enc, last_totp_step, is_verified, created_at
		FROM user_mfa_methods
		WHERE user_id = ? AND method_type = 'totp'
		ORDER BY is_verified DESC, created_at DESC LIMIT 1
	`, userID).Scan(&m.ID, &m.UserID, &m.MethodType, &m.SecretEnc, &m.LastTOTPStep, &m.IsVerified, &m.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *mysqlCredentialRepository) UpdateTOTPStepAndVerify(ctx context.Context, id string, step int64) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_mfa_methods SET last_totp_step = ?, is_verified = 1 WHERE id = ?
	`, step, id)
	return err
}

func (r *mysqlCredentialRepository) AddPasswordHistory(ctx context.Context, userID, passwordHash string) error {
	id, _ := uuid.NewV7()
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO password_history (id, user_id, password_hash, created_at) VALUES (?, ?, ?, UTC_TIMESTAMP(6))
	`, id.String(), userID, passwordHash)
	return err
}

func (r *mysqlCredentialRepository) ListRecentPasswordHashes(ctx context.Context, userID string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 5
	}
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ?
	`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err == nil {
			out = append(out, h)
		}
	}
	return out, nil
}

func (r *mysqlCredentialRepository) CreateCredentialVerification(ctx context.Context, v *domain.CredentialVerification) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO credential_verifications (
			id, user_id, purpose, target_contact_enc, target_blind_idx, otp_hash, attempt_count, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, v.ID, v.UserID, v.Purpose, v.TargetContactEnc, v.TargetBlindIdx, v.OTPHash, v.AttemptCount, v.ExpiresAt.UTC(), v.CreatedAt.UTC())
	return err
}

func (r *mysqlCredentialRepository) GetLatestCredentialVerification(ctx context.Context, userID, purpose string) (*domain.CredentialVerification, error) {
	var v domain.CredentialVerification
	var enc, blind sql.NullString
	var consumed sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, user_id, purpose, target_contact_enc, target_blind_idx, otp_hash, attempt_count, expires_at, consumed_at, created_at
		FROM credential_verifications
		WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
		ORDER BY created_at DESC LIMIT 1
	`, userID, purpose).Scan(
		&v.ID, &v.UserID, &v.Purpose, &enc, &blind, &v.OTPHash, &v.AttemptCount, &v.ExpiresAt, &consumed, &v.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.TargetContactEnc = enc.String
	v.TargetBlindIdx = blind.String
	if consumed.Valid {
		v.ConsumedAt = &consumed.Time
	}
	return &v, nil
}

func (r *mysqlCredentialRepository) ConsumeCredentialVerification(ctx context.Context, id string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE credential_verifications SET consumed_at = UTC_TIMESTAMP(6) WHERE id = ? AND consumed_at IS NULL
	`, id)
	return err
}
