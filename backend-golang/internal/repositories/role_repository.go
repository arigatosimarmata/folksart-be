package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

const (
	roleColumns       = "id, name, display_name, description, is_privileged, is_system, tenant_id, created_at, updated_at"
	permissionColumns = "id, code, resource, action, description, created_at"
)

type mysqlRoleRepository struct {
	db *sql.DB
}

// NewRoleRepository initializes a MySQL-backed RoleRepository
func NewRoleRepository(db *sql.DB) domain.RoleRepository {
	return &mysqlRoleRepository{db: db}
}

func scanRoleRow(scan func(dest ...any) error) (domain.Role, error) {
	var role domain.Role
	var desc sql.NullString
	err := scan(
		&role.ID, &role.Name, &role.DisplayName, &desc,
		&role.IsPrivileged, &role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt,
	)
	if err != nil {
		return domain.Role{}, err
	}
	role.Description = desc.String
	return role, nil
}

func (r *mysqlRoleRepository) GetByID(ctx context.Context, id string) (*domain.Role, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf("SELECT %s FROM roles WHERE id = ?", roleColumns)
	role, err := scanRoleRow(exec.QueryRowContext(ctx, query, id).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by id: %w", err)
	}

	perms, err := r.getRolePermissions(ctx, role.ID)
	if err != nil {
		return nil, err
	}
	role.Permissions = perms
	return &role, nil
}

func (r *mysqlRoleRepository) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf("SELECT %s FROM roles WHERE name = ? LIMIT 1", roleColumns)
	role, err := scanRoleRow(exec.QueryRowContext(ctx, query, name).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by name: %w", err)
	}

	perms, err := r.getRolePermissions(ctx, role.ID)
	if err != nil {
		return nil, err
	}
	role.Permissions = perms
	return &role, nil
}

func (r *mysqlRoleRepository) GetByNameInTenant(ctx context.Context, tenantID, name string) (*domain.Role, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf("SELECT %s FROM roles WHERE tenant_id = ? AND name = ? LIMIT 1", roleColumns)
	role, err := scanRoleRow(exec.QueryRowContext(ctx, query, tenantID, name).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by tenant and name: %w", err)
	}

	perms, err := r.getRolePermissions(ctx, role.ID)
	if err != nil {
		return nil, err
	}
	role.Permissions = perms
	return &role, nil
}

func (r *mysqlRoleRepository) List(ctx context.Context, tenantID string) ([]domain.Role, error) {
	exec := getTxOrDB(ctx, r.db)
	var query string
	var rows *sql.Rows
	var err error

	if tenantID != "" {
		query = fmt.Sprintf("SELECT %s FROM roles WHERE tenant_id = ? ORDER BY name ASC", roleColumns)
		rows, err = exec.QueryContext(ctx, query, tenantID)
	} else {
		query = fmt.Sprintf("SELECT %s FROM roles ORDER BY name ASC", roleColumns)
		rows, err = exec.QueryContext(ctx, query)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to query roles: %w", err)
	}
	defer rows.Close()

	roles := make([]domain.Role, 0)
	for rows.Next() {
		role, err := scanRoleRow(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("failed to scan role: %w", err)
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate roles: %w", err)
	}
	_ = rows.Close()

	for i := range roles {
		perms, err := r.getRolePermissions(ctx, roles[i].ID)
		if err != nil {
			return nil, err
		}
		roles[i].Permissions = perms
	}
	return roles, nil
}

func (r *mysqlRoleRepository) getRolePermissions(ctx context.Context, roleID string) ([]string, error) {
	exec := getTxOrDB(ctx, r.db)
	query := `SELECT p.code FROM permissions p INNER JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ? ORDER BY p.code ASC`
	rows, err := exec.QueryContext(ctx, query, roleID)
	if err != nil {
		return nil, fmt.Errorf("query role permissions: %w", err)
	}
	defer rows.Close()

	codes := make([]string, 0)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, fmt.Errorf("scan role permission: %w", err)
		}
		codes = append(codes, code)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role permissions: %w", err)
	}
	return codes, rows.Close()
}

func (r *mysqlRoleRepository) Store(ctx context.Context, role *domain.Role) error {
	log.Printf("[ALERT QUERY] INSERT into roles for role: %s", role.Name)
	query := `INSERT INTO roles (id, name, display_name, description, is_privileged, is_system, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`

	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, role.ID, role.Name, role.DisplayName, role.Description, role.IsPrivileged, role.IsSystem, role.TenantID, role.CreatedAt)
	if err != nil {
		return wrapDuplicateEntry(err, "role name already exists in tenant", "failed to store role")
	}
	return nil
}

func (r *mysqlRoleRepository) Update(ctx context.Context, role *domain.Role) error {
	_, _, err := r.UpdateAndBumpTenantEpoch(ctx, role)
	return err
}

func (r *mysqlRoleRepository) UpdateAndBumpTenantEpoch(ctx context.Context, role *domain.Role) (int64, int64, error) {
	if role == nil || strings.TrimSpace(role.ID) == "" || strings.TrimSpace(role.TenantID) == "" {
		return 0, 0, fmt.Errorf("%w: role id and tenant_id are required", errs.ErrBadRequest)
	}
	log.Printf("[ALERT QUERY] UPDATE roles for role ID: %s, tenant: %s", role.ID, role.TenantID)
	executor := getTxOrDB(ctx, r.db)

	res, err := executor.ExecContext(ctx, `
		UPDATE roles
		SET display_name = ?, description = ?, role_version = role_version + 1, updated_at = UTC_TIMESTAMP(6)
		WHERE id = ? AND tenant_id = ? AND is_system = 0
	`, role.DisplayName, role.Description, role.ID, role.TenantID)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to update role: %w", err)
	}
	if aff, affErr := res.RowsAffected(); affErr == nil && aff == 0 {
		return 0, 0, errs.ErrNotFound
	}

	var roleVer int64
	if err := executor.QueryRowContext(ctx, `SELECT role_version FROM roles WHERE id = ? AND tenant_id = ?`, role.ID, role.TenantID).Scan(&roleVer); err != nil {
		return 0, 0, fmt.Errorf("failed to read role version: %w", err)
	}
	tenantVer, err := bumpTenantEpochOnExecutor(ctx, executor, role.TenantID)
	if err != nil {
		return 0, 0, err
	}
	return tenantVer, roleVer, nil
}

func (r *mysqlRoleRepository) Delete(ctx context.Context, id string) error {
	log.Printf("[ALERT QUERY] DELETE from roles for role ID: %s", id)
	executor := getTxOrDB(ctx, r.db)
	if _, err := executor.ExecContext(ctx, `DELETE FROM roles WHERE id = ? AND is_system = 0`, id); err != nil {
		return fmt.Errorf("failed to delete role: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) DeleteAndBumpTenantEpoch(ctx context.Context, tenantID, roleID string) (int64, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(roleID) == "" {
		return 0, fmt.Errorf("%w: tenant_id and role_id are required", errs.ErrBadRequest)
	}
	log.Printf("[ALERT QUERY] DELETE from roles for role ID: %s, tenant: %s", roleID, tenantID)
	executor := getTxOrDB(ctx, r.db)
	res, err := executor.ExecContext(ctx, `DELETE FROM roles WHERE id = ? AND tenant_id = ? AND is_system = 0`, roleID, tenantID)
	if err != nil {
		return 0, fmt.Errorf("failed to delete role: %w", err)
	}
	if aff, affErr := res.RowsAffected(); affErr == nil && aff == 0 {
		return 0, errs.ErrNotFound
	}
	return bumpTenantEpochOnExecutor(ctx, executor, tenantID)
}

func bumpTenantEpochOnExecutor(ctx context.Context, exec queryExecutor, tenantID string) (int64, error) {
	res, err := exec.ExecContext(ctx, `UPDATE tenants SET tenant_authz_version = tenant_authz_version + 1 WHERE id = ?`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("failed to bump tenant authz version: %w", err)
	}
	if aff, affErr := res.RowsAffected(); affErr == nil && aff == 0 {
		return 0, errs.ErrNotFound
	}
	var ver int64
	if err := exec.QueryRowContext(ctx, `SELECT tenant_authz_version FROM tenants WHERE id = ?`, tenantID).Scan(&ver); err != nil {
		return 0, fmt.Errorf("failed to read tenant authz version: %w", err)
	}
	return ver, nil
}

type sqlQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func resolveMembershipInTenant(ctx context.Context, exec sqlQueryRower, tenantID, targetID string) (string, string, error) {
	tenantID = strings.TrimSpace(tenantID)
	targetID = strings.TrimSpace(targetID)
	if tenantID == "" || targetID == "" {
		return "", "", fmt.Errorf("%w: tenant_id and target_id are required", errs.ErrBadRequest)
	}
	var memID, userID string
	// Support passing membership_id directly via path /:id or resolving by (tenant_id, user_id), strictly scoped to tenantID.
	if err := exec.QueryRowContext(ctx, `SELECT id, user_id FROM tenant_memberships WHERE id = ? AND tenant_id = ? LIMIT 1`, targetID, tenantID).Scan(&memID, &userID); err == nil && memID != "" {
		return memID, userID, nil
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("failed to resolve tenant membership: %w", err)
	}
	if err := exec.QueryRowContext(ctx, `SELECT id, user_id FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? LIMIT 1`, tenantID, targetID).Scan(&memID, &userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", fmt.Errorf("%w: target membership not found in tenant", errs.ErrNotFound)
		}
		return "", "", fmt.Errorf("failed to resolve tenant membership: %w", err)
	}
	return memID, userID, nil
}

func (r *mysqlRoleRepository) ResolveTenantMembership(ctx context.Context, tenantID, targetID string) (string, string, error) {
	executor := getTxOrDB(ctx, r.db)
	return resolveMembershipInTenant(ctx, executor, tenantID, targetID)
}

func (r *mysqlRoleRepository) AssignRoleToUser(ctx context.Context, userRole *domain.UserRole) error {
	_, err := r.AssignRoleAndBumpMemberEpoch(ctx, userRole)
	return err
}

func (r *mysqlRoleRepository) AssignRoleAndBumpMemberEpoch(ctx context.Context, userRole *domain.UserRole) (int64, error) {
	if userRole == nil || strings.TrimSpace(userRole.TenantID) == "" || strings.TrimSpace(userRole.RoleID) == "" {
		return 0, fmt.Errorf("%w: tenant_id and role_id are required", errs.ErrBadRequest)
	}
	tenantID := strings.TrimSpace(userRole.TenantID)
	executor := getTxOrDB(ctx, r.db)

	var roleTenantID string
	if err := executor.QueryRowContext(ctx, `SELECT tenant_id FROM roles WHERE id = ? LIMIT 1`, userRole.RoleID).Scan(&roleTenantID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("%w: role not found", errs.ErrNotFound)
		}
		return 0, fmt.Errorf("failed to verify role tenant: %w", err)
	}
	if roleTenantID != tenantID {
		return 0, fmt.Errorf("%w: role not found in tenant", errs.ErrNotFound)
	}

	var memID string
	var err error
	if memTarget := strings.TrimSpace(userRole.MembershipID); memTarget != "" {
		var resolvedUserID string
		memID, resolvedUserID, err = resolveMembershipInTenant(ctx, executor, tenantID, memTarget)
		if err != nil {
			return 0, err
		}
		if uid := strings.TrimSpace(userRole.UserID); uid != "" && uid != resolvedUserID {
			return 0, fmt.Errorf("%w: membership does not belong to user in tenant", errs.ErrNotFound)
		}
	} else {
		memID, _, err = resolveMembershipInTenant(ctx, executor, tenantID, userRole.UserID)
		if err != nil {
			return 0, err
		}
	}

	log.Printf("[ALERT QUERY] INSERT into user_roles for user/member: %s, membership: %s, role: %s, tenant: %s", userRole.UserID, memID, userRole.RoleID, tenantID)
	source := userRole.Source
	if source == "" {
		source = "direct"
	}
	query := `
		INSERT INTO user_roles (id, membership_id, role_id, source, assigned_by, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at), assigned_by = VALUES(assigned_by)
	`
	if _, err := executor.ExecContext(ctx, query, userRole.ID, memID, userRole.RoleID, source, userRole.AssignedBy, userRole.ExpiresAt, userRole.CreatedAt); err != nil {
		return 0, fmt.Errorf("failed to assign role to user: %w", err)
	}
	if _, err := executor.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ? AND tenant_id = ?`, memID, tenantID); err != nil {
		return 0, fmt.Errorf("failed to bump membership authz version: %w", err)
	}
	var newVer int64
	if err := executor.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ? AND tenant_id = ?`, memID, tenantID).Scan(&newVer); err != nil {
		return 0, fmt.Errorf("failed to read membership authz version: %w", err)
	}
	return newVer, nil
}

func (r *mysqlRoleRepository) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	log.Printf("[ALERT QUERY] DELETE from user_roles for user/member: %s, role: %s", userID, roleID)
	executor := getTxOrDB(ctx, r.db)
	query := `DELETE FROM user_roles WHERE role_id = ? AND (membership_id = ? OR membership_id IN (SELECT id FROM tenant_memberships WHERE user_id = ?))`
	if _, err := executor.ExecContext(ctx, query, roleID, userID, userID); err != nil {
		return fmt.Errorf("failed to remove role from user: %w", err)
	}
	_, _ = executor.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ? OR user_id = ?`, userID, userID)
	return nil
}

func (r *mysqlRoleRepository) RemoveRoleAndBumpMemberEpoch(ctx context.Context, tenantID, targetID, roleID string) (string, string, int64, error) {
	tenantID = strings.TrimSpace(tenantID)
	targetID = strings.TrimSpace(targetID)
	roleID = strings.TrimSpace(roleID)
	if tenantID == "" || targetID == "" || roleID == "" {
		return "", "", 0, fmt.Errorf("%w: tenant_id, target_id, and role_id are required", errs.ErrBadRequest)
	}

	executor := getTxOrDB(ctx, r.db)
	var roleTenantID string
	if err := executor.QueryRowContext(ctx, `SELECT tenant_id FROM roles WHERE id = ? LIMIT 1`, roleID).Scan(&roleTenantID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", 0, fmt.Errorf("%w: role not found", errs.ErrNotFound)
		}
		return "", "", 0, fmt.Errorf("failed to verify role tenant: %w", err)
	}
	if roleTenantID != tenantID {
		return "", "", 0, fmt.Errorf("%w: role not found in tenant", errs.ErrNotFound)
	}

	memID, resolvedUserID, err := resolveMembershipInTenant(ctx, executor, tenantID, targetID)
	if err != nil {
		return "", "", 0, err
	}

	log.Printf("[ALERT QUERY] DELETE from user_roles for membership: %s, role: %s, tenant: %s", memID, roleID, tenantID)
	res, err := executor.ExecContext(ctx, `DELETE FROM user_roles WHERE membership_id = ? AND role_id = ?`, memID, roleID)
	if err != nil {
		return "", "", 0, fmt.Errorf("failed to remove role from membership: %w", err)
	}
	if aff, affErr := res.RowsAffected(); affErr == nil && aff == 0 {
		return "", "", 0, errs.ErrNotFound
	}
	if _, err := executor.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ? AND tenant_id = ?`, memID, tenantID); err != nil {
		return "", "", 0, fmt.Errorf("failed to bump membership authz version: %w", err)
	}
	var newVer int64
	if err := executor.QueryRowContext(ctx, `SELECT authz_version FROM tenant_memberships WHERE id = ? AND tenant_id = ?`, memID, tenantID).Scan(&newVer); err != nil {
		return "", "", 0, fmt.Errorf("failed to read membership authz version: %w", err)
	}
	return memID, resolvedUserID, newVer, nil
}

func (r *mysqlRoleRepository) GetUserRoles(ctx context.Context, userID string) ([]domain.Role, error) {
	exec := getTxOrDB(ctx, r.db)
	query := fmt.Sprintf(`
		SELECT %s FROM roles r
		INNER JOIN user_roles ur ON r.id = ur.role_id
		WHERE (ur.membership_id = ? OR ur.membership_id IN (SELECT id FROM tenant_memberships WHERE user_id = ?))
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, "r.id, r.name, r.display_name, r.description, r.is_privileged, r.is_system, r.tenant_id, r.created_at, r.updated_at")
	rows, err := exec.QueryContext(ctx, query, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query user roles: %w", err)
	}
	defer rows.Close()

	roles := make([]domain.Role, 0)
	for rows.Next() {
		if role, err := scanRoleRow(rows.Scan); err == nil {
			roles = append(roles, role)
		}
	}
	return roles, nil
}

type mysqlPermissionRepository struct {
	db *sql.DB
}

// NewPermissionRepository initializes a MySQL-backed PermissionRepository
func NewPermissionRepository(db *sql.DB) domain.PermissionRepository {
	return &mysqlPermissionRepository{db: db}
}

func (p *mysqlPermissionRepository) List(ctx context.Context) ([]domain.Permission, error) {
	exec := getTxOrDB(ctx, p.db)
	query := fmt.Sprintf("SELECT %s FROM permissions ORDER BY code ASC", permissionColumns)
	rows, err := exec.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query permissions: %w", err)
	}
	defer rows.Close()

	perms := make([]domain.Permission, 0)
	for rows.Next() {
		var perm domain.Permission
		var desc sql.NullString
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &desc, &perm.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan permission: %w", err)
		}
		perm.Description = desc.String
		perms = append(perms, perm)
	}
	return perms, rows.Err()
}

func (p *mysqlPermissionRepository) GetByRoleID(ctx context.Context, roleID string) ([]domain.Permission, error) {
	exec := getTxOrDB(ctx, p.db)
	query := `SELECT p.id, p.code, p.resource, p.action, p.description, p.created_at FROM permissions p INNER JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ?`
	rows, err := exec.QueryContext(ctx, query, roleID)
	if err != nil {
		return nil, fmt.Errorf("failed to query permissions for role: %w", err)
	}
	defer rows.Close()

	perms := make([]domain.Permission, 0)
	for rows.Next() {
		var perm domain.Permission
		var desc sql.NullString
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &desc, &perm.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan role permission: %w", err)
		}
		perm.Description = desc.String
		perms = append(perms, perm)
	}
	return perms, rows.Err()
}

func resolvePermissionID(ctx context.Context, exec interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, idOrCode string) (string, error) {
	var permID string
	err := exec.QueryRowContext(ctx, `SELECT id FROM permissions WHERE id = ? OR code = ? LIMIT 1`, idOrCode, idOrCode).Scan(&permID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: unknown permission %s", errs.ErrBadRequest, idOrCode)
	}
	if err != nil {
		return "", fmt.Errorf("resolve permission %s: %w", idOrCode, err)
	}
	return permID, nil
}

func (p *mysqlPermissionRepository) AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error {
	log.Printf("[ALERT QUERY] INSERT into role_permissions for role: %s, perm: %s", roleID, permissionID)
	executor := getTxOrDB(ctx, p.db)
	resolvedID, err := resolvePermissionID(ctx, executor, permissionID)
	if err != nil {
		return err
	}
	query := `INSERT INTO role_permissions (role_id, permission_id, assigned_at) VALUES (?, ?, UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE assigned_at = UTC_TIMESTAMP(6)`
	if _, err := executor.ExecContext(ctx, query, roleID, resolvedID); err != nil {
		return fmt.Errorf("failed to assign permission to role: %w", err)
	}
	return nil
}

func (p *mysqlPermissionRepository) ReplaceRolePermissions(ctx context.Context, roleID string, permissions []string) error {
	log.Printf("[ALERT QUERY] REPLACE role_permissions for role: %s", roleID)
	executor := getTxOrDB(ctx, p.db)

	resolvedIDs := make([]string, 0, len(permissions))
	seen := make(map[string]struct{}, len(permissions))
	for _, token := range permissions {
		trimmed := strings.TrimSpace(token)
		if trimmed == "" || trimmed == "*" {
			return fmt.Errorf("%w: invalid permission %q", errs.ErrBadRequest, token)
		}
		resolvedID, err := resolvePermissionID(ctx, executor, trimmed)
		if err != nil {
			return err
		}
		if _, dup := seen[resolvedID]; dup {
			continue
		}
		seen[resolvedID] = struct{}{}
		resolvedIDs = append(resolvedIDs, resolvedID)
	}

	if _, err := executor.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = ?`, roleID); err != nil {
		return fmt.Errorf("failed to clear role permissions: %w", err)
	}
	for _, resolvedID := range resolvedIDs {
		if _, err := executor.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id, assigned_at) VALUES (?, ?, UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE assigned_at = UTC_TIMESTAMP(6)`, roleID, resolvedID); err != nil {
			return fmt.Errorf("failed to assign permission to role: %w", err)
		}
	}
	return nil
}
