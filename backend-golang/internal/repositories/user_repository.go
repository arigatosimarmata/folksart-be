package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

const userColumns = `id, default_tenant_id, name, username, email_blind_idx, phone_blind_idx,
	email_enc, phone_enc, password_hash, user_type, status, kyc_status, department,
	wallet_ref, user_dek_kms_ref, user_dek_erased_at, mfa_enabled, risk_score,
	is_verified, failed_attempts, locked_until, cooling_off_until, created_at, updated_at`

type mysqlUserRepository struct {
	db            *sql.DB
	blindIndexKey []byte
}

func NewUserRepository(db *sql.DB) domain.UserRepository {
	return &mysqlUserRepository{db: db}
}

func NewUserRepositoryWithBlindIndex(db *sql.DB, blindIndexKey []byte) domain.UserRepository {
	return &mysqlUserRepository{db: db, blindIndexKey: blindIndexKey}
}

func (r *mysqlUserRepository) GetByID(ctx context.Context, id string) (*domain.IAMUser, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_users WHERE id = ?", userColumns)
	return r.scanSingleUser(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, id))
}

func (r *mysqlUserRepository) GetByIDInTenant(ctx context.Context, tenantID, userID string) (*domain.IAMUser, error) {
	query := `
		SELECT u.id, tm.tenant_id, u.name, u.username, u.email_blind_idx, u.phone_blind_idx,
		       u.email_enc, u.phone_enc, u.password_hash, u.user_type, u.status, u.kyc_status, tm.department,
		       u.wallet_ref, u.user_dek_kms_ref, u.user_dek_erased_at, u.mfa_enabled, u.risk_score,
		       u.is_verified, u.failed_attempts, u.locked_until, u.cooling_off_until, u.created_at, u.updated_at,
		       COALESCE((
		           SELECT r.name
		           FROM user_roles ur
		           INNER JOIN roles r ON r.id = ur.role_id
		           WHERE ur.membership_id = tm.id
		             AND r.tenant_id = tm.tenant_id
		             AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
		           ORDER BY r.is_privileged DESC, ur.created_at ASC
		           LIMIT 1
		       ), '') AS primary_role
		FROM iam_users u
		INNER JOIN tenant_memberships tm ON tm.user_id = u.id AND tm.tenant_id = ?
		WHERE u.id = ?
		LIMIT 1`
	var u domain.IAMUser
	var phoneBlindIdx, phoneEnc, passwordHash, walletRef sql.NullString
	var dekErasedAt, lockedUntil, coolingOffUntil sql.NullTime
	err := getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, tenantID, userID).Scan(
		&u.ID, &u.DefaultTenantID, &u.Name, &u.Username, &u.EmailBlindIdx, &phoneBlindIdx,
		&u.EmailEnc, &phoneEnc, &passwordHash, &u.UserType, &u.Status, &u.KYCStatus, &u.Department,
		&walletRef, &u.UserDEKKMSRef, &dekErasedAt, &u.MFAEnabled, &u.RiskScore,
		&u.IsVerified, &u.FailedAttempts, &lockedUntil, &coolingOffUntil, &u.CreatedAt, &u.UpdatedAt,
		&u.Role,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan tenant user: %w", err)
	}
	u.TenantID = u.DefaultTenantID
	u.PhoneBlindIdx = phoneBlindIdx.String
	u.PhoneEnc = phoneEnc.String
	u.PasswordHash = passwordHash.String
	u.WalletRef = walletRef.String
	if dekErasedAt.Valid {
		u.UserDEKErasedAt = &dekErasedAt.Time
	}
	if lockedUntil.Valid {
		u.LockedUntil = &lockedUntil.Time
	}
	if coolingOffUntil.Valid {
		u.CoolingOffUntil = &coolingOffUntil.Time
	}
	return &u, nil
}

func (r *mysqlUserRepository) GetByEmail(ctx context.Context, email string) (*domain.IAMUser, error) {
	idx := email
	if len(r.blindIndexKey) > 0 {
		idx = security.BlindIndex(r.blindIndexKey, email)
	}
	return r.GetByEmailBlindIdx(ctx, idx)
}

func (r *mysqlUserRepository) GetByEmailBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_users WHERE email_blind_idx = ?", userColumns)
	return r.scanSingleUser(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, blindIdx))
}

func (r *mysqlUserRepository) GetByPhoneBlindIdx(ctx context.Context, blindIdx string) (*domain.IAMUser, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_users WHERE phone_blind_idx = ?", userColumns)
	return r.scanSingleUser(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, blindIdx))
}

func (r *mysqlUserRepository) GetByUsername(ctx context.Context, username string) (*domain.IAMUser, error) {
	query := fmt.Sprintf("SELECT %s FROM iam_users WHERE username = ?", userColumns)
	return r.scanSingleUser(getTxOrDB(ctx, r.db).QueryRowContext(ctx, query, username))
}

func (r *mysqlUserRepository) scanSingleUser(row *sql.Row) (*domain.IAMUser, error) {
	var u domain.IAMUser
	var phoneBlindIdx, phoneEnc, passwordHash, walletRef sql.NullString
	var dekErasedAt, lockedUntil, coolingOffUntil sql.NullTime

	err := row.Scan(
		&u.ID, &u.DefaultTenantID, &u.Name, &u.Username, &u.EmailBlindIdx, &phoneBlindIdx,
		&u.EmailEnc, &phoneEnc, &passwordHash, &u.UserType, &u.Status, &u.KYCStatus, &u.Department,
		&walletRef, &u.UserDEKKMSRef, &dekErasedAt, &u.MFAEnabled, &u.RiskScore,
		&u.IsVerified, &u.FailedAttempts, &lockedUntil, &coolingOffUntil, &u.CreatedAt, &u.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan user: %w", err)
	}

	u.TenantID = u.DefaultTenantID
	u.PhoneBlindIdx = phoneBlindIdx.String
	u.PhoneEnc = phoneEnc.String
	u.PasswordHash = passwordHash.String
	u.WalletRef = walletRef.String
	if dekErasedAt.Valid {
		u.UserDEKErasedAt = &dekErasedAt.Time
	}
	if lockedUntil.Valid {
		u.LockedUntil = &lockedUntil.Time
	}
	if coolingOffUntil.Valid {
		u.CoolingOffUntil = &coolingOffUntil.Time
	}
	return &u, nil
}

func (r *mysqlUserRepository) List(ctx context.Context, filter domain.UserFilter) ([]domain.IAMUser, int, error) {
	conditions, args := r.buildFilterConditions(filter)
	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	exec := getTxOrDB(ctx, r.db)
	fromClause := "FROM iam_users u LEFT JOIN tenant_memberships tm ON tm.user_id = u.id AND tm.tenant_id = u.default_tenant_id"
	if filter.TenantID != "" {
		fromClause = "FROM iam_users u INNER JOIN tenant_memberships tm ON tm.user_id = u.id AND tm.tenant_id = ?"
		args = append([]any{filter.TenantID}, args...)
	}

	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(DISTINCT u.id) %s %s", fromClause, whereClause)
	if err := exec.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count users: %w", err)
	}

	limitOffsetClause := ""
	if filter.Limit > 0 {
		limitOffsetClause = " LIMIT ? OFFSET ?"
		args = append(args, filter.Limit, filter.Offset)
	}

	fetchQuery := fmt.Sprintf(`
		SELECT u.id, COALESCE(tm.tenant_id, u.default_tenant_id), u.name, u.username, u.email_blind_idx, u.phone_blind_idx,
		       u.email_enc, u.phone_enc, u.password_hash, u.user_type, u.status, u.kyc_status, COALESCE(tm.department, u.department),
		       u.wallet_ref, u.user_dek_kms_ref, u.user_dek_erased_at, u.mfa_enabled, u.risk_score,
		       u.is_verified, u.failed_attempts, u.locked_until, u.cooling_off_until, u.created_at, u.updated_at,
		       COALESCE((
		           SELECT r.name
		           FROM user_roles ur
		           INNER JOIN roles r ON r.id = ur.role_id
		           WHERE ur.membership_id = tm.id
		             AND r.tenant_id = tm.tenant_id
		             AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
		           ORDER BY r.is_privileged DESC, ur.created_at ASC
		           LIMIT 1
		       ), '') AS primary_role
		%s %s ORDER BY u.created_at DESC%s`, fromClause, whereClause, limitOffsetClause)
	rows, err := exec.QueryContext(ctx, fetchQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	users := make([]domain.IAMUser, 0)
	for rows.Next() {
		var u domain.IAMUser
		var phoneBlindIdx, phoneEnc, passwordHash, walletRef sql.NullString
		var dekErasedAt, lockedUntil, coolingOffUntil sql.NullTime
		err := rows.Scan(
			&u.ID, &u.DefaultTenantID, &u.Name, &u.Username, &u.EmailBlindIdx, &phoneBlindIdx,
			&u.EmailEnc, &phoneEnc, &passwordHash, &u.UserType, &u.Status, &u.KYCStatus, &u.Department,
			&walletRef, &u.UserDEKKMSRef, &dekErasedAt, &u.MFAEnabled, &u.RiskScore,
			&u.IsVerified, &u.FailedAttempts, &lockedUntil, &coolingOffUntil, &u.CreatedAt, &u.UpdatedAt,
			&u.Role,
		)
		if err != nil {
			continue
		}
		u.TenantID = u.DefaultTenantID
		u.PhoneBlindIdx = phoneBlindIdx.String
		u.PhoneEnc = phoneEnc.String
		u.PasswordHash = passwordHash.String
		u.WalletRef = walletRef.String
		if dekErasedAt.Valid {
			u.UserDEKErasedAt = &dekErasedAt.Time
		}
		if lockedUntil.Valid {
			u.LockedUntil = &lockedUntil.Time
		}
		if coolingOffUntil.Valid {
			u.CoolingOffUntil = &coolingOffUntil.Time
		}
		users = append(users, u)
	}
	return users, total, nil
}

func (r *mysqlUserRepository) buildFilterConditions(filter domain.UserFilter) ([]string, []any) {
	var conditions []string
	var args []any

	if filter.Search != "" {
		conditions = append(conditions, "(u.name LIKE ? OR u.username LIKE ? OR u.id = ?)")
		wildcard := "%" + filter.Search + "%"
		args = append(args, wildcard, wildcard, filter.Search)
	}
	if filter.Status != "" {
		conditions = append(conditions, "u.status = ?")
		args = append(args, filter.Status)
	}
	if filter.Department != "" {
		conditions = append(conditions, "COALESCE(tm.department, u.department) = ?")
		args = append(args, filter.Department)
	}
	if filter.UserType != "" {
		conditions = append(conditions, "u.user_type = ?")
		args = append(args, filter.UserType)
	}
	if filter.Role != "" {
		conditions = append(conditions, `EXISTS (
			SELECT 1 FROM user_roles ur
			INNER JOIN roles r ON r.id = ur.role_id
			WHERE ur.membership_id = tm.id
			  AND r.tenant_id = tm.tenant_id
			  AND (r.name = ? OR r.id = ?)
			  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
		)`)
		args = append(args, filter.Role, filter.Role)
	}
	return conditions, args
}

func scanUserRows(rows *sql.Rows) []domain.IAMUser {
	users := make([]domain.IAMUser, 0)
	for rows.Next() {
		var u domain.IAMUser
		var phoneBlindIdx, phoneEnc, passwordHash, walletRef sql.NullString
		var dekErasedAt, lockedUntil, coolingOffUntil sql.NullTime

		err := rows.Scan(
			&u.ID, &u.DefaultTenantID, &u.Name, &u.Username, &u.EmailBlindIdx, &phoneBlindIdx,
			&u.EmailEnc, &phoneEnc, &passwordHash, &u.UserType, &u.Status, &u.KYCStatus, &u.Department,
			&walletRef, &u.UserDEKKMSRef, &dekErasedAt, &u.MFAEnabled, &u.RiskScore,
			&u.IsVerified, &u.FailedAttempts, &lockedUntil, &coolingOffUntil, &u.CreatedAt, &u.UpdatedAt,
		)
		if err != nil {
			continue
		}
		u.TenantID = u.DefaultTenantID
		u.PhoneBlindIdx = phoneBlindIdx.String
		u.PhoneEnc = phoneEnc.String
		u.PasswordHash = passwordHash.String
		u.WalletRef = walletRef.String
		if dekErasedAt.Valid {
			u.UserDEKErasedAt = &dekErasedAt.Time
		}
		if lockedUntil.Valid {
			u.LockedUntil = &lockedUntil.Time
		}
		if coolingOffUntil.Valid {
			u.CoolingOffUntil = &coolingOffUntil.Time
		}
		users = append(users, u)
	}
	return users
}

func (r *mysqlUserRepository) Store(ctx context.Context, u *domain.IAMUser) error {
	tenantID := u.DefaultTenantID
	if tenantID == "" {
		tenantID = u.TenantID
	}
	emailBlind := u.EmailBlindIdx
	if emailBlind == "" && len(r.blindIndexKey) > 0 && u.Email != "" {
		emailBlind = security.BlindIndex(r.blindIndexKey, u.Email)
	}
	emailEnc := u.EmailEnc
	if emailEnc == "" {
		emailEnc = u.Email
	}
	var phoneBlind, phoneEnc, pwdHash, walletRef sql.NullString
	if u.PhoneBlindIdx != "" {
		phoneBlind = sql.NullString{String: u.PhoneBlindIdx, Valid: true}
	}
	if u.PhoneEnc != "" {
		phoneEnc = sql.NullString{String: u.PhoneEnc, Valid: true}
	}
	if u.PasswordHash != "" {
		pwdHash = sql.NullString{String: u.PasswordHash, Valid: true}
	}
	if u.WalletRef != "" {
		walletRef = sql.NullString{String: u.WalletRef, Valid: true}
	}
	dekRef := u.UserDEKKMSRef
	if dekRef == "" {
		dekRef = "local-kms:v1:pending"
	}

	query := `INSERT INTO iam_users (
		id, default_tenant_id, name, username, email_blind_idx, phone_blind_idx,
		email_enc, phone_enc, password_hash, user_type, status, kyc_status, department,
		wallet_ref, user_dek_kms_ref, mfa_enabled, risk_score, is_verified,
		failed_attempts, locked_until, cooling_off_until, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query,
		u.ID, tenantID, u.Name, u.Username, emailBlind, phoneBlind,
		emailEnc, phoneEnc, pwdHash, u.UserType, u.Status, u.KYCStatus, u.Department,
		walletRef, dekRef, u.MFAEnabled, u.RiskScore, u.IsVerified,
		u.FailedAttempts, u.LockedUntil, u.CoolingOffUntil, u.CreatedAt.UTC(),
	)
	if err != nil {
		return wrapDuplicateEntry(err, "user with identical email, phone, or username already exists", "failed to store user")
	}
	return nil
}

func (r *mysqlUserRepository) Update(ctx context.Context, u *domain.IAMUser) error {
	tenantID := u.DefaultTenantID
	if tenantID == "" {
		tenantID = u.TenantID
	}
	query := `UPDATE iam_users SET name = ?, status = ?, kyc_status = ?, department = ?,
		risk_score = ?, mfa_enabled = ?, user_type = ?, default_tenant_id = ?, is_verified = ?
		WHERE id = ?`
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query,
		u.Name, u.Status, u.KYCStatus, u.Department,
		u.RiskScore, u.MFAEnabled, u.UserType, tenantID, u.IsVerified, u.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}
	return nil
}

func (r *mysqlUserRepository) UpdateFailedAttempts(ctx context.Context, id string, attempts int, lockedUntil *time.Time) error {
	query := `UPDATE iam_users SET failed_attempts = ?, locked_until = ? WHERE id = ?`
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query, attempts, lockedUntil, id)
	if err != nil {
		return fmt.Errorf("failed to update user login attempts: %w", err)
	}
	return nil
}

func (r *mysqlUserRepository) UpdatePassword(ctx context.Context, id, passwordHash string, coolingOffUntil *time.Time) error {
	query := `UPDATE iam_users SET password_hash = ?, cooling_off_until = COALESCE(?, cooling_off_until) WHERE id = ?`
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query, passwordHash, coolingOffUntil, id)
	return err
}

func (r *mysqlUserRepository) UpdateContact(ctx context.Context, id, channel, encryptedVal, blindIdx string, coolingOffUntil time.Time) error {
	var query string
	if channel == "phone" {
		query = `UPDATE iam_users SET phone_enc = ?, phone_blind_idx = ?, cooling_off_until = ?, is_verified = 1 WHERE id = ?`
	} else {
		query = `UPDATE iam_users SET email_enc = ?, email_blind_idx = ?, cooling_off_until = ?, is_verified = 1 WHERE id = ?`
	}
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, query, encryptedVal, blindIdx, coolingOffUntil.UTC(), id)
	return err
}

func (r *mysqlUserRepository) SetMFAEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `UPDATE iam_users SET mfa_enabled = ? WHERE id = ?`, enabled, id)
	return err
}

func (r *mysqlUserRepository) UpdateWalletRef(ctx context.Context, userID, walletRef string) error {
	log.Printf("[ALERT QUERY] UPDATE iam_users wallet_ref for user: %s", userID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `UPDATE iam_users SET wallet_ref = ? WHERE id = ?`, walletRef, userID)
	return err
}

func (r *mysqlUserRepository) EraseUserDEKAndClose(ctx context.Context, userID string, erasedAt time.Time) error {
	log.Printf("[ALERT QUERY] CRYPTOGRAPHIC ERASURE + CLOSE iam_users id=%s", userID)
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `
		UPDATE iam_users
		SET status = 'Closed', user_dek_kms_ref = 'ERASED', user_dek_erased_at = ?, mfa_enabled = 0
		WHERE id = ?
	`, erasedAt.UTC(), userID)
	return err
}

func (r *mysqlUserRepository) Delete(ctx context.Context, id string) error {
	_, err := getTxOrDB(ctx, r.db).ExecContext(ctx, `DELETE FROM iam_users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	return nil
}
