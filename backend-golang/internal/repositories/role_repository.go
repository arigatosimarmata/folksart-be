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

func (r *mysqlRoleRepository) GetByID(ctx context.Context, id string) (*domain.Role, error) {
	query := fmt.Sprintf("SELECT %s FROM roles WHERE id = ?", roleColumns)
	var role domain.Role
	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&role.ID, &role.Name, &role.DisplayName, &role.Description,
		&role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by id: %w", err)
	}

	perms, err := r.getRolePermissions(ctx, role.ID)
	if err == nil {
		role.Permissions = perms
	}

	return &role, nil
}

func (r *mysqlRoleRepository) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	query := fmt.Sprintf("SELECT %s FROM roles WHERE name = ?", roleColumns)
	var role domain.Role
	err := r.db.QueryRowContext(ctx, query, name).Scan(
		&role.ID, &role.Name, &role.DisplayName, &role.Description,
		&role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get role by name: %w", err)
	}

	perms, err := r.getRolePermissions(ctx, role.ID)
	if err == nil {
		role.Permissions = perms
	}

	return &role, nil
}

func (r *mysqlRoleRepository) List(ctx context.Context, tenantID string) ([]domain.Role, error) {
	var query string
	var rows *sql.Rows
	var err error

	if tenantID != "" {
		query = fmt.Sprintf("SELECT %s FROM roles WHERE tenant_id = ? OR tenant_id = 'default' ORDER BY name ASC", roleColumns)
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
		var role domain.Role
		err := rows.Scan(
			&role.ID, &role.Name, &role.DisplayName, &role.Description,
			&role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt,
		)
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
	query := `UPDATE roles SET display_name = ?, description = ?, is_system = ?, tenant_id = ? WHERE id = ?`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, role.DisplayName, role.Description, role.IsSystem, role.TenantID, role.ID)
	if err != nil {
		return fmt.Errorf("failed to update role: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) Delete(ctx context.Context, id string) error {
	log.Printf("[ALERT QUERY] DELETE from roles for role ID: %s", id)
	query := `DELETE FROM roles WHERE id = ? AND is_system = FALSE`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("failed to delete role: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) AssignRoleToUser(ctx context.Context, userRole *domain.UserRole) error {
	log.Printf("[ALERT QUERY] INSERT into user_roles for user: %s, role: %s", userRole.UserID, userRole.RoleID)
	query := `INSERT INTO user_roles (id, user_id, role_id, tenant_id, expires_at, assigned_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, userRole.ID, userRole.UserID, userRole.RoleID, userRole.TenantID, userRole.ExpiresAt, userRole.AssignedBy, userRole.CreatedAt)
	if err != nil {
		return fmt.Errorf("failed to assign role to user: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	log.Printf("[ALERT QUERY] DELETE from user_roles for user: %s, role: %s", userID, roleID)
	query := `DELETE FROM user_roles WHERE user_id = ? AND role_id = ?`
	
	executor := getTxOrDB(ctx, r.db)
	_, err := executor.ExecContext(ctx, query, userID, roleID)
	if err != nil {
		return fmt.Errorf("failed to remove role from user: %w", err)
	}
	return nil
}

func (r *mysqlRoleRepository) GetUserRoles(ctx context.Context, userID string) ([]domain.Role, error) {
	query := fmt.Sprintf(`SELECT r.id, r.name, r.display_name, r.description, r.is_system, r.tenant_id, r.created_at, r.updated_at FROM roles r INNER JOIN user_roles ur ON r.id = ur.role_id WHERE ur.user_id = ? AND (ur.expires_at IS NULL OR ur.expires_at > NOW())`)
	rows, err := r.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to query user roles: %w", err)
	}
	defer rows.Close()

	roles := make([]domain.Role, 0)
	for rows.Next() {
		var role domain.Role
		if err := rows.Scan(&role.ID, &role.Name, &role.DisplayName, &role.Description, &role.IsSystem, &role.TenantID, &role.CreatedAt, &role.UpdatedAt); err == nil {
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
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &perm.Description, &perm.CreatedAt); err == nil {
			perms = append(perms, perm)
		}
	}
	return perms, nil
}

func (p *mysqlPermissionRepository) GetByRoleID(ctx context.Context, roleID string) ([]domain.Permission, error) {
	query := fmt.Sprintf(`SELECT p.%s FROM permissions p INNER JOIN role_permissions rp ON p.id = rp.permission_id WHERE rp.role_id = ?`, permissionColumns)
	rows, err := p.db.QueryContext(ctx, query, roleID)
	if err != nil {
		return nil, fmt.Errorf("failed to query permissions for role: %w", err)
	}
	defer rows.Close()

	perms := make([]domain.Permission, 0)
	for rows.Next() {
		var perm domain.Permission
		if err := rows.Scan(&perm.ID, &perm.Code, &perm.Resource, &perm.Action, &perm.Description, &perm.CreatedAt); err == nil {
			perms = append(perms, perm)
		}
	}
	return perms, nil
}

func (p *mysqlPermissionRepository) AssignPermissionToRole(ctx context.Context, roleID, permissionID string) error {
	log.Printf("[ALERT QUERY] INSERT into role_permissions for role: %s, perm: %s", roleID, permissionID)
	query := `INSERT INTO role_permissions (role_id, permission_id, assigned_at) VALUES (?, ?, NOW()) ON DUPLICATE KEY UPDATE assigned_at = NOW()`
	
	executor := getTxOrDB(ctx, p.db)
	_, err := executor.ExecContext(ctx, query, roleID, permissionID)
	if err != nil {
		return fmt.Errorf("failed to assign permission to role: %w", err)
	}
	return nil
}
