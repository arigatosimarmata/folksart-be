package repositories

import (
	"context"
	"database/sql"
	"log"
	"time"

	"folksart-be/backend-golang/errs"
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

func (r *mysqlCredentialRepository) GetLatestPendingRegistration(ctx context.Context, tenantID, blindIdx, deviceID string) (*domain.PendingRegistration, error) {
	var reg domain.PendingRegistration
	var verifiedAt sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, tenant_id, normalized_contact, contact_blind_idx, channel,
			otp_hash, device_id, payload_enc, attempt_count, expires_at, verified_at, created_at
		FROM pending_registrations
		WHERE tenant_id = ? AND contact_blind_idx = ? AND device_id = ?
		ORDER BY created_at DESC, id DESC LIMIT 1
	`, tenantID, blindIdx, deviceID).Scan(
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
	return requireOTPUpdate(getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE pending_registrations SET verified_at = UTC_TIMESTAMP(6)
		WHERE id = ? AND verified_at IS NULL AND expires_at > UTC_TIMESTAMP(6)
	`, id))
}

func (r *mysqlCredentialRepository) ReservePendingOTPAttempt(ctx context.Context, id string, limit int) error {
	return requireOTPUpdate(getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE pending_registrations SET attempt_count = attempt_count + 1
		WHERE id = ? AND verified_at IS NULL AND expires_at > UTC_TIMESTAMP(6) AND attempt_count < ?
	`, id, limit))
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
	return requireOTPUpdate(getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_mfa_methods SET last_totp_step = ?, is_verified = 1 WHERE id = ? AND last_totp_step < ?
	`, step, id, step))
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
		WHERE user_id = ? AND purpose = ?
		ORDER BY created_at DESC, id DESC LIMIT 1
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
	return requireOTPUpdate(getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE credential_verifications SET consumed_at = UTC_TIMESTAMP(6)
		WHERE id = ? AND consumed_at IS NULL AND expires_at > UTC_TIMESTAMP(6)
	`, id))
}

func (r *mysqlCredentialRepository) ReserveCredentialOTPAttempt(ctx context.Context, id string, limit int) error {
	return requireOTPUpdate(getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE credential_verifications SET attempt_count = attempt_count + 1
		WHERE id = ? AND consumed_at IS NULL AND expires_at > UTC_TIMESTAMP(6) AND attempt_count < ?
	`, id, limit))
}

func requireOTPUpdate(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errs.ErrUnauthorized
	}
	return nil
}

func (r *mysqlCredentialRepository) ReplaceRecoveryCodes(ctx context.Context, userID string, codeHashes []string) error {
	log.Printf("[ALERT QUERY] REPLACE recovery_codes in user_mfa_methods for user: %s", userID)
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		DELETE FROM user_mfa_methods WHERE user_id = ? AND method_type = 'recovery_code'
	`, userID); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, h := range codeHashes {
		id, _ := uuid.NewV7()
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO user_mfa_methods (id, user_id, method_type, recovery_code_hash, is_verified, created_at)
			VALUES (?, ?, 'recovery_code', ?, 1, ?)
		`, id.String(), userID, h, now); err != nil {
			return err
		}
	}
	return nil
}

func (r *mysqlCredentialRepository) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error) {
	log.Printf("[ALERT QUERY] CONSUME recovery_code in user_mfa_methods for user: %s", userID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_mfa_methods
		SET used_at = UTC_TIMESTAMP(6)
		WHERE user_id = ? AND method_type = 'recovery_code' AND recovery_code_hash = ? AND used_at IS NULL
	`, userID, codeHash)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func (r *mysqlCredentialRepository) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var cnt int
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_mfa_methods
		WHERE user_id = ? AND method_type = 'recovery_code' AND used_at IS NULL
	`, userID).Scan(&cnt)
	return cnt, err
}

func (r *mysqlCredentialRepository) CreateWebAuthnCredential(ctx context.Context, cred *domain.WebAuthnCredential) error {
	log.Printf("[ALERT QUERY] INSERT webauthn credential in user_mfa_methods for user: %s", cred.UserID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		INSERT INTO user_mfa_methods (
			id, user_id, method_type, secret_enc, webauthn_credential_id, webauthn_public_key, webauthn_sign_counter, is_verified, created_at
		) VALUES (?, ?, 'webauthn', ?, ?, ?, ?, 1, ?)
	`, cred.ID, cred.UserID, cred.Label, cred.CredentialID, cred.PublicKey, cred.SignCounter, cred.CreatedAt.UTC())
	return err
}

func (r *mysqlCredentialRepository) ListWebAuthnCredentials(ctx context.Context, userID string) ([]domain.WebAuthnCredential, error) {
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, `
		SELECT id, user_id, COALESCE(secret_enc, 'Passkey'), webauthn_credential_id, webauthn_public_key, webauthn_sign_counter, created_at
		FROM user_mfa_methods
		WHERE user_id = ? AND method_type = 'webauthn' AND is_verified = 1
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.WebAuthnCredential, 0)
	for rows.Next() {
		var c domain.WebAuthnCredential
		if err := rows.Scan(&c.ID, &c.UserID, &c.Label, &c.CredentialID, &c.PublicKey, &c.SignCounter, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *mysqlCredentialRepository) GetWebAuthnCredentialByCredID(ctx context.Context, userID, credID string) (*domain.WebAuthnCredential, error) {
	var c domain.WebAuthnCredential
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, user_id, COALESCE(secret_enc, 'Passkey'), webauthn_credential_id, webauthn_public_key, webauthn_sign_counter, created_at
		FROM user_mfa_methods
		WHERE user_id = ? AND method_type = 'webauthn' AND webauthn_credential_id = ? AND is_verified = 1
		LIMIT 1
	`, userID, credID).Scan(&c.ID, &c.UserID, &c.Label, &c.CredentialID, &c.PublicKey, &c.SignCounter, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *mysqlCredentialRepository) UpdateWebAuthnSignCounter(ctx context.Context, id string, newCounter uint64) error {
	log.Printf("[ALERT QUERY] UPDATE webauthn sign_counter in user_mfa_methods id=%s", id)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_mfa_methods SET webauthn_sign_counter = ? WHERE id = ? AND method_type = 'webauthn'
	`, newCounter, id)
	return err
}

func (r *mysqlCredentialRepository) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	log.Printf("[ALERT QUERY] DELETE webauthn credential id=%s user=%s", id, userID)
	res, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		DELETE FROM user_mfa_methods WHERE id = ? AND user_id = ? AND method_type = 'webauthn'
	`, id, userID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return errs.ErrNotFound
	}
	return nil
}
