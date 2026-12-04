package cmd

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
	"github.com/spf13/cobra"
)

var seedCmd = &cobra.Command{
	Use:   "seed",
	Short: "Run idempotent baseline seed (folksart_consumer tenant, permissions, system roles, SoD rules)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withLogging("seed", func(_ *logger.Logger) error { return runSeed(cmd.Context()) })
	},
}

func init() {
	rootCmd.AddCommand(seedCmd)
}

func openMigrationDir(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

const defaultConsumerTenantID = "0193a800-0000-7000-8000-000000000001"

type seedRoleSpec struct {
	ID           string
	Name         string
	DisplayName  string
	ActorType    string
	IsPrivileged bool
	Permissions  []string
}

func runSeed(ctx context.Context) error {
	db, err := config.OpenDB(ctx, config.AppConfig.MySQLPrimary, false)
	if err != nil {
		return err
	}
	defer db.Close()

	return SeedBaseline(ctx, db)
}

// SeedBaseline inserts baseline tenant, permissions, system roles, and SoD rules idempotently.
func SeedBaseline(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `
		INSERT INTO tenants (id, slug, name, status, data_region, tenant_authz_version, security_policy)
		VALUES (?, 'folksart_consumer', 'FolksArt Consumer Platform', 'active', 'ap-southeast-1', 1,
		        JSON_OBJECT('admin_ip_cidr', JSON_ARRAY('10.0.0.0/8'), 'mfa_required_for_admin', true))
		ON DUPLICATE KEY UPDATE name = VALUES(name)
	`, defaultConsumerTenantID); err != nil {
		return fmt.Errorf("seed default tenant: %w", err)
	}

	permCodes := []string{
		"ciam:profile:read", "ciam:profile:update", "ciam:session:manage", "ciam:mfa:manage",
		"ciam:contact:change", "ciam:kyc:submit", "ciam:account:close",
		"iam:member:read", "iam:member:manage", "iam:scim:sync",
		"iam:service_client:read", "iam:service_client:manage", "iam:token:introspect",
		"rbac:role:read", "rbac:role:manage", "rbac:role:assign", "rbac:sod:manage",
		"iga:request:create", "iga:request:approve_l1", "iga:request:approve_l2", "iga:review:manage", "iga:review:certify",
		"authz:policy:read", "authz:policy:manage", "authz:policy:enforce",
		"kyc:verification:read", "kyc:document:download", "kyc:verification:decide_l1", "kyc:verification:decide_checker",
		"support:recovery:initiate", "support:recovery:approve", "audit:log:read", "audit:report:export",
		"tenant:policy:manage", "tenant:killswitch:execute", "platform:breakglass:execute",
	}

	permIDs := make(map[string]string, len(permCodes))
	for i, code := range permCodes {
		parts := strings.Split(code, ":")
		resource, action := parts[0]+":"+parts[1], parts[2]
		id := fmt.Sprintf("0193a801-0000-7000-8000-%012d", i+1)
		permIDs[code] = id
		if _, err := db.ExecContext(ctx, `
			INSERT IGNORE INTO permissions (id, code, resource, action, description)
			VALUES (?, ?, ?, ?, ?)
		`, id, code, resource, action, "Baseline IAM permission "+code); err != nil {
			return fmt.Errorf("seed permission %s: %w", code, err)
		}
	}

	roles := []seedRoleSpec{
		{
			ID: "0193a802-0000-7000-8000-000000000001", Name: "customer_default", DisplayName: "Customer Default",
			ActorType: "customer", IsPrivileged: false,
			Permissions: []string{"ciam:profile:read", "ciam:profile:update", "ciam:session:manage", "ciam:mfa:manage", "ciam:contact:change", "ciam:kyc:submit", "ciam:account:close"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000002", Name: "tenant_admin", DisplayName: "Tenant Administrator",
			ActorType: "workforce", IsPrivileged: true,
			Permissions: []string{"iam:member:read", "iam:member:manage", "rbac:role:read", "rbac:role:manage", "rbac:role:assign", "authz:policy:read", "authz:policy:manage", "iga:review:manage", "tenant:policy:manage"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000003", Name: "security_reviewer", DisplayName: "Security Reviewer",
			ActorType: "workforce", IsPrivileged: true,
			Permissions: []string{"iga:request:approve_l2", "authz:policy:enforce", "rbac:sod:manage", "audit:log:read"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000004", Name: "manager_approver", DisplayName: "Manager Approver",
			ActorType: "workforce", IsPrivileged: false,
			Permissions: []string{"iga:request:approve_l1", "iga:review:certify", "iam:member:read"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000005", Name: "kyc_reviewer", DisplayName: "KYC Reviewer L1",
			ActorType: "workforce", IsPrivileged: false,
			Permissions: []string{"kyc:verification:read", "kyc:document:download", "kyc:verification:decide_l1"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000006", Name: "kyc_checker", DisplayName: "KYC High-Risk Checker",
			ActorType: "workforce", IsPrivileged: true,
			Permissions: []string{"kyc:verification:read", "kyc:document:download", "kyc:verification:decide_checker"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000007", Name: "support_maker", DisplayName: "Support Recovery Maker",
			ActorType: "workforce", IsPrivileged: false,
			Permissions: []string{"support:recovery:initiate", "iam:member:read"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000008", Name: "support_checker", DisplayName: "Support Recovery Checker",
			ActorType: "workforce", IsPrivileged: true,
			Permissions: []string{"support:recovery:approve", "iam:member:read"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000009", Name: "platform_super_admin", DisplayName: "Platform Super Admin",
			ActorType: "workforce", IsPrivileged: true,
			Permissions: []string{"tenant:killswitch:execute", "iam:service_client:read", "iam:service_client:manage", "iam:token:introspect", "audit:log:read", "audit:report:export"},
		},
		{
			ID: "0193a802-0000-7000-8000-000000000010", Name: "audit_readonly", DisplayName: "Audit Readonly",
			ActorType: "workforce", IsPrivileged: false,
			Permissions: []string{"audit:log:read", "audit:report:export"},
		},
	}

	roleIDs := make(map[string]string, len(roles))
	for _, r := range roles {
		roleIDs[r.Name] = r.ID
		if _, err := db.ExecContext(ctx, `
			INSERT IGNORE INTO roles (id, tenant_id, name, display_name, description, actor_type, role_version, is_privileged, is_system)
			VALUES (?, ?, ?, ?, ?, ?, 1, ?, 1)
		`, r.ID, defaultConsumerTenantID, r.Name, r.DisplayName, "System role "+r.Name, r.ActorType, r.IsPrivileged); err != nil {
			return fmt.Errorf("seed role %s: %w", r.Name, err)
		}
		for _, p := range r.Permissions {
			pid := permIDs[p]
			if _, err := db.ExecContext(ctx, `
				INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)
			`, r.ID, pid); err != nil {
				return fmt.Errorf("seed role_permission %s->%s: %w", r.Name, p, err)
			}
		}
	}

	sodPairs := []struct {
		id, code, a, b, mode, reason string
	}{
		{"0193a803-0000-7000-8000-000000000001", "SOD-01", "support_maker", "support_checker", "block", "4-eyes maker-checker enforcement on support account recovery"},
		{"0193a803-0000-7000-8000-000000000002", "SOD-02", "kyc_reviewer", "kyc_checker", "block", "L1 KYC reviewer cannot act as 2nd high-risk checker"},
		{"0193a803-0000-7000-8000-000000000003", "SOD-03", "tenant_admin", "audit_readonly", "require_security_approval", "Tenant admin modifying policies cannot hold unreviewed auditor role"},
	}
	for _, s := range sodPairs {
		a, b := roleIDs[s.a], roleIDs[s.b]
		if a > b {
			a, b = b, a
		}
		if _, err := db.ExecContext(ctx, `
			INSERT IGNORE INTO sod_rules (id, tenant_id, rule_code, role_a_id, role_b_id, enforcement_mode, reason, is_active)
			VALUES (?, ?, ?, ?, ?, ?, ?, 1)
		`, s.id, defaultConsumerTenantID, s.code, a, b, s.mode, s.reason); err != nil {
			return fmt.Errorf("seed sod rule %s: %w", s.code, err)
		}
	}

	log.Println("[SEED] Baseline tenant, permissions, system roles, and SoD rules applied idempotently.")
	return nil
}
