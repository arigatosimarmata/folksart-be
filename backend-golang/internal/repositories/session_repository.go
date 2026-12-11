package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const sessionColumns = `id, created_at, tenant_id, user_id, actor_type, family_id, device_id,
	device_name, device_type, ip_address, access_token_hash, refresh_token_hash,
	mfa_verified_at, rotated_at, is_consumed, is_revoked, idle_expires_at, last_active_at, expires_at`

type mysqlSessionRepository struct {
	db *sql.DB
}

func NewSessionRepository(db *sql.DB) domain.SessionRepository {
	return &mysqlSessionRepository{db: db}
}

func (r *mysqlSessionRepository) Create(ctx context.Context, s *domain.Session) error {
	return r.CreateWithTokenIndex(ctx, s, s.AccessTokenHash, s.RefreshTokenHash, s.ExpiresAt, s.ExpiresAt)
}

// CreateWithTokenIndex inserts into partitioned user_sessions and writes partition-pruning
// lookup entries into session_token_index inside the same UnitOfWork transaction.
func (r *mysqlSessionRepository) CreateWithTokenIndex(
	ctx context.Context, s *domain.Session, accessHash, refreshHash string, accessExp, refreshExp time.Time,
) error {
	exec := getTxOrDB(ctx, r.db)
	createdUTC := s.CreatedAt.UTC()
	deviceType := s.DeviceType
	if deviceType == "" {
		deviceType = "web"
	}
	actorType := s.ActorType
	if actorType == "" {
		actorType = "customer"
	}
	idleExp := s.IdleExpiresAt
	if idleExp.IsZero() {
		idleExp = s.ExpiresAt
	}

	if _, err := exec.ExecContext(ctx, `
		INSERT INTO user_sessions (
			id, created_at, tenant_id, user_id, actor_type, family_id, device_id,
			device_name, device_type, ip_address, access_token_hash, refresh_token_hash,
			mfa_verified_at, is_consumed, is_revoked, idle_expires_at, last_active_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
	`,
		s.ID, createdUTC, s.TenantID, s.UserID, actorType, s.FamilyID, s.DeviceID,
		s.Device, deviceType, s.IPAddress, accessHash, refreshHash,
		s.MFAVerifiedAt, s.IsRevoked, idleExp.UTC(), s.LastActiveAt.UTC(), s.ExpiresAt.UTC(),
	); err != nil {
		return fmt.Errorf("insert user_sessions: %w", err)
	}

	if accessHash != "" {
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO session_token_index (token_hash, session_id, session_created_at, token_kind, expires_at)
			VALUES (?, ?, ?, 'access', ?)
		`, accessHash, s.ID, createdUTC, accessExp.UTC()); err != nil {
			return fmt.Errorf("insert access session_token_index: %w", err)
		}
	}
	if refreshHash != "" {
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO session_token_index (token_hash, session_id, session_created_at, token_kind, expires_at)
			VALUES (?, ?, ?, 'refresh', ?)
		`, refreshHash, s.ID, createdUTC, refreshExp.UTC()); err != nil {
			return fmt.Errorf("insert refresh session_token_index: %w", err)
		}
	}
	return nil
}

func (r *mysqlSessionRepository) LookupTokenIndex(ctx context.Context, tokenHash string) (string, time.Time, string, time.Time, bool, error) {
	var sid, kind string
	var createdAt, exp time.Time
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `
		SELECT session_id, session_created_at, token_kind, expires_at
		FROM session_token_index WHERE token_hash = ?
	`, tokenHash).Scan(&sid, &createdAt, &kind, &exp)
	if err == sql.ErrNoRows {
		return "", time.Time{}, "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, "", time.Time{}, false, err
	}
	return sid, createdAt, kind, exp, true, nil
}

func (r *mysqlSessionRepository) GetByID(ctx context.Context, id string) (*domain.Session, error) {
	query := fmt.Sprintf("SELECT %s FROM user_sessions WHERE id = ? AND is_revoked = 0 LIMIT 1", sessionColumns)
	return scanSingleSession(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, id))
}

// GetByIDPartitioned uses composite PK (id, created_at) to guarantee single-partition pruning.
func (r *mysqlSessionRepository) GetByIDPartitioned(ctx context.Context, id string, createdAt time.Time) (*domain.Session, error) {
	query := fmt.Sprintf("SELECT %s FROM user_sessions WHERE id = ? AND created_at = ? AND is_revoked = 0", sessionColumns)
	return scanSingleSession(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, id, createdAt.UTC()))
}

func (r *mysqlSessionRepository) GetByRefreshTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error) {
	sid, createdAt, _, _, found, err := r.LookupTokenIndex(ctx, tokenHash)
	if err != nil || !found {
		return nil, err
	}
	return r.GetByIDPartitioned(ctx, sid, createdAt)
}

func (r *mysqlSessionRepository) RotateSessionTokens(
	ctx context.Context, sessionID string, createdAt time.Time,
	oldRefreshHash, newAccessHash, newRefreshHash string, newAccessExp, newRefreshExp time.Time,
) error {
	exec := getTxOrDB(ctx, r.db)
	now := time.Now().UTC()
	if _, err := exec.ExecContext(ctx, `
		UPDATE user_sessions
		SET access_token_hash = ?, refresh_token_hash = ?, rotated_at = ?, last_active_at = ?, idle_expires_at = ?
		WHERE id = ? AND created_at = ? AND is_revoked = 0
	`, newAccessHash, newRefreshHash, now, now, newRefreshExp.UTC(), sessionID, createdAt.UTC()); err != nil {
		return err
	}
	if _, err := exec.ExecContext(ctx, `
		INSERT INTO session_token_index (token_hash, session_id, session_created_at, token_kind, expires_at)
		VALUES (?, ?, ?, 'access', ?), (?, ?, ?, 'refresh', ?)
		ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)
	`, newAccessHash, sessionID, createdAt.UTC(), newAccessExp.UTC(), newRefreshHash, sessionID, createdAt.UTC(), newRefreshExp.UTC()); err != nil {
		return err
	}
	_ = oldRefreshHash
	return nil
}

func (r *mysqlSessionRepository) ListByUserID(ctx context.Context, userID string) ([]domain.Session, error) {
	since := time.Now().UTC().Add(-31 * 24 * time.Hour)
	query := fmt.Sprintf(`
		SELECT %s FROM user_sessions
		WHERE user_id = ? AND created_at >= ? AND is_revoked = 0 AND expires_at > UTC_TIMESTAMP(6)
		ORDER BY last_active_at DESC
	`, sessionColumns)
	rows, err := getTxOrDB(ctx, r.db).QueryContext(ctx, query, userID, since)
	if err != nil {
		return nil, fmt.Errorf("failed to query sessions: %w", err)
	}
	defer rows.Close()

	sessions := make([]domain.Session, 0)
	for rows.Next() {
		s, err := scanSessionRow(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (r *mysqlSessionRepository) HasRecentDevice(ctx context.Context, userID, deviceID string, since time.Time) (bool, error) {
	var known bool
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM user_sessions WHERE created_at >= ? AND user_id = ? AND device_id = ?
	)`, since.UTC(), userID, deviceID).Scan(&known)
	return known, err
}

func (r *mysqlSessionRepository) Revoke(ctx context.Context, id string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `UPDATE user_sessions SET is_revoked = 1 WHERE id = ?`, id)
	return err
}

func (r *mysqlSessionRepository) RevokePartitioned(ctx context.Context, id string, createdAt time.Time) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_sessions SET is_revoked = 1 WHERE id = ? AND created_at = ?
	`, id, createdAt.UTC())
	return err
}

func (r *mysqlSessionRepository) RevokeFamily(ctx context.Context, familyID string) error {
	since := time.Now().UTC().Add(-31 * 24 * time.Hour)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_sessions SET is_revoked = 1 WHERE family_id = ? AND created_at >= ?
	`, familyID, since)
	return err
}

func (r *mysqlSessionRepository) RevokeAllByUserID(ctx context.Context, userID string) error {
	since := time.Now().UTC().Add(-31 * 24 * time.Hour)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ? AND created_at >= ?
	`, userID, since)
	return err
}

func (r *mysqlSessionRepository) RevokeByUserInTenant(ctx context.Context, tenantID, userID string) error {
	since := time.Now().UTC().Add(-31 * 24 * time.Hour)
	exec := getTxOrDB(ctx, r.db)
	if _, err := exec.ExecContext(ctx, `
		DELETE sti FROM session_token_index sti
		INNER JOIN user_sessions us
		  ON us.id = sti.session_id AND us.created_at = sti.session_created_at
		WHERE us.tenant_id = ? AND us.user_id = ? AND us.created_at >= ?
	`, tenantID, userID, since); err != nil {
		return err
	}
	_, err := exec.ExecContext(ctx, `
		UPDATE user_sessions SET is_revoked = 1
		WHERE tenant_id = ? AND user_id = ? AND created_at >= ?
	`, tenantID, userID, since)
	return err
}

func (r *mysqlSessionRepository) RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string) error {
	since := time.Now().UTC().Add(-31 * 24 * time.Hour)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ? AND created_at >= ? AND id <> ?
	`, userID, since, keepSessionID)
	return err
}

func scanSingleSession(row *sql.Row) (*domain.Session, error) {
	var s domain.Session
	var mfaVerifiedAt, rotatedAt sql.NullTime
	err := row.Scan(
		&s.ID, &s.CreatedAt, &s.TenantID, &s.UserID, &s.ActorType, &s.FamilyID, &s.DeviceID,
		&s.Device, &s.DeviceType, &s.IPAddress, &s.AccessTokenHash, &s.RefreshTokenHash,
		&mfaVerifiedAt, &rotatedAt, &s.IsConsumed, &s.IsRevoked, &s.IdleExpiresAt, &s.LastActiveAt, &s.ExpiresAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan session: %w", err)
	}
	if mfaVerifiedAt.Valid {
		s.MFAVerifiedAt = &mfaVerifiedAt.Time
	}
	if rotatedAt.Valid {
		s.RotatedAt = &rotatedAt.Time
	}
	return &s, nil
}

func scanSessionRow(rows *sql.Rows) (domain.Session, error) {
	var s domain.Session
	var mfaVerifiedAt, rotatedAt sql.NullTime
	err := rows.Scan(
		&s.ID, &s.CreatedAt, &s.TenantID, &s.UserID, &s.ActorType, &s.FamilyID, &s.DeviceID,
		&s.Device, &s.DeviceType, &s.IPAddress, &s.AccessTokenHash, &s.RefreshTokenHash,
		&mfaVerifiedAt, &rotatedAt, &s.IsConsumed, &s.IsRevoked, &s.IdleExpiresAt, &s.LastActiveAt, &s.ExpiresAt,
	)
	if mfaVerifiedAt.Valid {
		s.MFAVerifiedAt = &mfaVerifiedAt.Time
	}
	if rotatedAt.Valid {
		s.RotatedAt = &rotatedAt.Time
	}
	return s, err
}
