package cmd

import (
	"fmt"
	"log"
	"strconv"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/mysql"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/spf13/cobra"
)

var migrateCmd = &cobra.Command{
	Use:   "migrate [up|down|force <version>]",
	Short: "Run database migrations (pre-deploy isolated job)",
	Args:  cobra.MaximumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withLogging("migrate", func(_ *logger.Logger) error { return runMigrations(args) })
	},
}

func init() {
	rootCmd.AddCommand(migrateCmd)
}

func runMigrations(args []string) error {
	cfg := config.AppConfig
	dsn := "mysql://" + config.BuildMySQLDSN(cfg.MySQLPrimary, true)
	sourceURL := "file://migrations"
	if _, err := fmt.Sscanf("", ""); err == nil {
		// Support running from repo root or backend-golang/
		if _, statErr := openMigrationDir("backend-golang/migrations"); statErr == nil {
			sourceURL = "file://backend-golang/migrations"
		}
	}

	m, err := migrate.New(sourceURL, dsn)
	if err != nil {
		return fmt.Errorf("initialize migration: %w", err)
	}
	defer m.Close()

	action := "up"
	if len(args) > 0 {
		action = args[0]
	}

	switch action {
	case "up":
		if err := m.Up(); err != nil && err != migrate.ErrNoChange {
			return fmt.Errorf("run migration up: %w", err)
		}
		log.Println("[MIGRATE] Database migrations applied successfully!")
	case "down":
		if err := m.Down(); err != nil && err != migrate.ErrNoChange {
			return fmt.Errorf("run migration down: %w", err)
		}
		log.Println("[MIGRATE] Database migrations rolled back successfully!")
	case "force":
		if len(args) < 2 {
			return fmt.Errorf("force requires target version integer")
		}
		v, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("invalid version %q: %w", args[1], err)
		}
		if err := m.Force(v); err != nil {
			return fmt.Errorf("force version %d: %w", v, err)
		}
		log.Printf("[MIGRATE] Forced migration version to %d", v)
	default:
		return fmt.Errorf("unsupported migrate command %q (use up, down, or force <version>)", action)
	}
	return nil
}
