package repositories

import (
	"context"
	"database/sql"
	"fmt"
	"log"

	"folksart-be/backend-golang/internal/domain"
)

const (
	roleColumns       = "id, name, display_name, description, is_system, tenant_id, created_at, updated_at"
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
		&role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt,
	)
	if err != nil {
		return domain.Role{}, err
	}
	role.Description = desc.String
	return role, nil
}

func (r *mysqlRoleRepository) GetByID(ctx context.Context, id string) (*domain.Role, error) {
	query := fmt.Sprintf("SELECT %s FROM roles WHERE id = ?", roleColumns)
	role, err := scanRoleRow(r.db.QueryRowContext(ctx, query, id).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by id: %w", err)
	}

	if perms, err := r.getRolePermissions(ctx, role.ID); err == nil {
		role.Permissions = perms
	}
	return &role, nil
}

func (r *mysqlRoleRepository) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	query := fmt.Sprintf("SELECT %s FROM roles WHERE name = ? LIMIT 1", roleColumns)
	role, err := scanRoleRow(r.db.QueryRowContext(ctx, query, name).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by name: %w", err)
	}

	if perms, err := r.getRolePermissions(ctx, role.ID); err == nil {
		role.Permissions = perms
	}
	return &role, nil
}

func (r *mysqlRoleRepository) GetByNameInTenant(ctx context.Context, tenantID, name string) (*domain.Role, error) {
	query := fmt.Sprintf("SELECT %s FROM roles WHERE tenant_id = ? AND name = ? LIMIT 1", roleColumns)
	role, err := scanRoleRow(r.db.QueryRowContext(ctx, query, tenantID, name).Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by tenant and name: %w", err)
	}

	if perms, err := r.getRolePermissions(ctx, role.ID); err == nil {
		role.Permissions = perms
	}
	return &role, nil
}

func (r *mysqlRoleRepository) List(ctx context.Context, tenantID string) ([]domain.Role, error) {
	var query string
	var rows *sql.Rows
	var err error

	if tenantID != "" {
		query = fmt.Sprintf("SELECT %s FROM roles WHERE tenant_id = ? ORDER BY name ASC", roleColumns)
		rows, err = r.db.QueryContext(ctx, query, tenantID)
	} else {
		query = fmt.Sprintf("SELECT %s FROM roles ORDER BY name ASC", roleColumns)
		rows, err = r.db.QueryContext(ctx, query)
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
		perms, _ := r.getRolePermissions(ctx, role.ID)
		role.Permissions = perms
		roles = append(roles, role)
	}

	return roles, nil
}

func (r *mysqlRoleRepository) getRolePermissions(ctx context.Context, roleID string) ([]string, error) {
	query := `SELECT p.code FROM permissions p INNER JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ?`
	rows, err := r.db.QueryContext(ctx, query, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	codes := make([]string, 0)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err == nil {
			codes = append(codes, code)
		}
	}
	return codes, nil
}

func (r *mysqlRoleRepository) Store(ctx context.Context, role *domain.Role) error {
	log.Printf("[ALERT QUERY] INSERT into roles for role: %s", role.Name)
	query := `INSERT INTO roles (id, name, display_name, description, is_system, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, role.ID, role.Name, role.DisplayName, role.Description, role.IsSystem, role.TenantID, role.CreatedAt)
	if err != nil {
		return fmt.Errorf("failed to store role: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) Update(ctx context.Context, role *domain.Role) error {
	log.Printf("[ALERT QUERY] UPDATE roles for role ID: %s", role.ID)
	query := `UPDATE roles SET display_name = ?, description = ?, role_version = role_version + 1, updated_at = UTC_TIMESTAMP(6) WHERE id = ? AND is_system = 0`

	executor := getTxOrDB(ctx, r.db)
	if _, err := executor.ExecContext(ctx, query, role.DisplayName, role.Description, role.ID); err != nil {
		return fmt.Errorf("failed to update role: %w", err)
	}
	if role.TenantID != "" {
		_, _ = executor.ExecContext(ctx, `UPDATE tenants SET tenant_authz_version = tenant_authz_version + 1 WHERE id = ?`, role.TenantID)
	}
	return nil
}

func (r *mysqlRoleRepository) Delete(ctx context.Context, id string) error {
	log.Printf("[ALERT QUERY] DELETE from roles for role ID: %s", id)
	query := `DELETE FROM roles WHERE id = ? AND is_system = 0`

	executor := getTxOrDB(ctx, r.db)
	if _, err := executor.ExecContext(ctx, query, id); err != nil {
		return fmt.Errorf("failed to delete role: %w", err)
	}
	return nil
}

func resolveMembershipID(ctx context.Context, exec interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, userRole *domain.UserRole) (string, error) {
	if userRole.MembershipID != "" {
		return userRole.MembershipID, nil
	}
	target := userRole.UserID
	if target == "" {
		return "", fmt.Errorf("user_id or membership_id is required")
	}
	var memID string
	// Support passing membership_id directly via path /:id or resolving by (tenant_id, user_id).
	if err := exec.QueryRowContext(ctx, `SELECT id FROM tenant_memberships WHERE id = ? LIMIT 1`, target).Scan(&memID); err == nil && memID != "" {
		return memID, nil
	}
	if userRole.TenantID != "" && userRole.TenantID != "default" {
		if err := exec.QueryRowContext(ctx, `SELECT id FROM tenant_memberships WHERE tenant_id = ? AND user_id = ? LIMIT 1`, userRole.TenantID, target).Scan(&memID); err == nil && memID != "" {
			return memID, nil
		}
	}
	if err := exec.QueryRowContext(ctx, `SELECT id FROM tenant_memberships WHERE user_id = ? LIMIT 1`, target).Scan(&memID); err != nil {
		return "", fmt.Errorf("failed to resolve tenant membership: %w", err)
	}
	return memID, nil
}

func (r *mysqlRoleRepository) AssignRoleToUser(ctx context.Context, userRole *domain.UserRole) error {
	log.Printf("[ALERT QUERY] INSERT into user_roles for user/member: %s, role: %s", userRole.UserID, userRole.RoleID)
	executor := getTxOrDB(ctx, r.db)
	memID, err := resolveMembershipID(ctx, executor, userRole)
	if err != nil {
		return err
	}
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
		return fmt.Errorf("failed to assign role to user: %w", err)
	}
	_, _ = executor.ExecContext(ctx, `UPDATE tenant_memberships SET authz_version = authz_version + 1 WHERE id = ?`, memID)
	return nil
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

func (r *mysqlRoleRepository) GetUserRoles(ctx context.Context, userID string) ([]domain.Role, error) {
	query := fmt.Sprintf(`
		SELECT %s FROM roles r
		INNER JOIN user_roles ur ON r.id = ur.role_id
		WHERE (ur.membership_id = ? OR ur.membership_id IN (SELECT id FROM tenant_memberships WHERE user_id = ?))
		  AND (ur.expires_at IS NULL OR ur.expires_at > UTC_TIMESTAMP(6))
	`, "r.id, r.name, r.display_name, r.description, r.is_system, r.tenant_id, r.created_at, r.updated_at")
	rows, err := r.db.QueryContext(ctx, query, userID, userID)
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
	query := fmt.Sprintf("SELECT %s FROM permissions ORDER BY code ASC", permissionColumns)
	rows, err := p.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query permissions: %w", err)
	}
	defer rows.Close()

	perms := make([]domain.Permission, 0)
	for rows.Next() {
		var perm domain.Permission
		var desc sql.NullString
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &desc, &perm.CreatedAt); err == nil {
			perm.Description = desc.String
			perms = append(perms, perm)
		}
	}
	return perms, nil
}

func (p *mysqlPermissionRepository) GetByRoleID(ctx context.Context, roleID string) ([]domain.Permission, error) {
	query := `SELECT p.id, p.code, p.resource, p.action, p.description, p.created_at FROM permissions p INNER JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ?`
	rows, err := p.db.QueryContext(ctx, query, roleID)
	if err != nil {
		return nil, fmt.Errorf("failed to query permissions for role: %w", err)
	}
	defer rows.Close()

	perms := make([]domain.Permission, 0)
	for rows.Next() {
		var perm domain.Permission
		var desc sql.NullString
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &desc, &perm.CreatedAt); err == nil {
			perm.Description = desc.String
			perms = append(perms, perm)
		}
	}
	return perms, nil
}

func resolvePermissionID(ctx context.Context, exec interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, idOrCode string) (string, error) {
	var permID string
	err := exec.QueryRowContext(ctx, `SELECT id FROM permissions WHERE id = ? OR code = ? LIMIT 1`, idOrCode, idOrCode).Scan(&permID)
	if err != nil {
		return "", err
	}
	return permID, nil
}

func (p *mysqlPermissionRepository) AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error {
	log.Printf("[ALERT QUERY] INSERT into role_permissions for role: %s, perm: %s", roleID, permissionID)
	executor := getTxOrDB(ctx, p.db)
	resolvedID, err := resolvePermissionID(ctx, executor, permissionID)
	if err != nil {
		return fmt.Errorf("resolve permission %s: %w", permissionID, err)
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
	if _, err := executor.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = ?`, roleID); err != nil {
		return fmt.Errorf("failed to clear role permissions: %w", err)
	}
	for _, token := range permissions {
		resolvedID, err := resolvePermissionID(ctx, executor, token)
		if err != nil {
			return fmt.Errorf("invalid permission %s: %w", token, err)
		}
		if _, err := executor.ExecContext(ctx, `INSERT INTO role_permissions (role_id, permission_id, assigned_at) VALUES (?, ?, UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE assigned_at = UTC_TIMESTAMP(6)`, roleID, resolvedID); err != nil {
			return fmt.Errorf("failed to assign permission to role: %w", err)
		}
	}
	return nil
}
