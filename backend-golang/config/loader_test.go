package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func isolateLoggingConfig(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	for _, key := range []string{"LOG_TO_STDOUT", "LOG_TO_FILE", "LOG_COMPRESS", "LOG_MAX_SIZE_MB",
		"LOG_MAX_BACKUPS", "LOG_RETENTION_DAYS", "LOG_MAINTENANCE_INTERVAL"} {
		t.Setenv(key, "")
	}
}

func TestLoggingDefaultsAndEnvironmentPrecedence(t *testing.T) {
	isolateLoggingConfig(t)
	var cfg Config
	if err := loadLoggingConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.LogToStdout || !cfg.LogToFile || !cfg.LogCompress || cfg.LogMaxSizeMB != 100 ||
		cfg.LogMaxBackups != 14 || cfg.LogRetentionDays != 7 || cfg.LogMaintenanceInterval != time.Minute {
		t.Fatalf("unexpected logging defaults: %+v", cfg)
	}
	viper.Set("LOG_MAX_SIZE_MB", 50)
	t.Setenv("LOG_MAX_SIZE_MB", "10")
	t.Setenv("LOG_MAINTENANCE_INTERVAL", "5m")
	if err := loadLoggingConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.LogMaxSizeMB != 10 || cfg.LogMaintenanceInterval != 5*time.Minute {
		t.Fatal("environment override not applied")
	}
}

func TestLoggingRejectsMalformedAndUnboundedValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"LOG_TO_FILE", "perhaps"}, {"LOG_TO_STDOUT", "perhaps"}, {"LOG_COMPRESS", "perhaps"},
		{"LOG_MAX_SIZE_MB", "abc"}, {"LOG_MAX_SIZE_MB", "0"},
		{"LOG_MAX_BACKUPS", "-1"}, {"LOG_RETENTION_DAYS", "0"}, {"LOG_RETENTION_DAYS", "999999999"},
		{"LOG_MAINTENANCE_INTERVAL", "invalid"}, {"LOG_MAINTENANCE_INTERVAL", "0s"}, {"LOG_MAINTENANCE_INTERVAL", "25h"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			isolateLoggingConfig(t)
			t.Setenv(tc.key, tc.value)
			var cfg Config
			if err := loadLoggingConfig(&cfg); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected error naming %s, got %v", tc.key, err)
			}
		})
	}
}

func TestDisabledFileLoggingDoesNotRequireFileLimits(t *testing.T) {
	isolateLoggingConfig(t)
	t.Setenv("LOG_TO_FILE", "false")
	t.Setenv("LOG_MAX_SIZE_MB", "invalid")
	t.Setenv("LOG_MAINTENANCE_INTERVAL", "invalid")
	t.Setenv("LOG_COMPRESS", "invalid")
	var cfg Config
	if err := loadLoggingConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.LogToFile || !cfg.LogToStdout {
		t.Fatal("stdout-only configuration not applied")
	}
}

func TestLoadConfigMissingAndMalformedFile(t *testing.T) {
	isolateLoggingConfig(t)
	dir := t.TempDir()
	t.Logf("Scratch directory (Go testing cleanup): %s", dir)
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previous); err != nil {
			t.Error(err)
		}
	})
	saved := AppConfig
	t.Cleanup(func() { AppConfig = saved })
	if err := LoadConfig(); err != nil {
		t.Fatalf("optional missing .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("malformed configuration without assignment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadConfig(); err == nil {
		t.Fatal("malformed configuration was ignored")
	}
}

func TestValidateRejectsUnsafeProductionDefaults(t *testing.T) {
	isolateLoggingConfig(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("development defaults should validate: %v", err)
	}
	cfg.Environment = "production"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production validation to reject wildcard CORS and dev secrets")
	}
	cfg.CORSAllowedOrigins = "https://console.folksart.id"
	cfg.Security.TokenPepperV1 = "prod-pepper-secret-0123456789abcdef"
	cfg.Security.BlindIndexKey = "prod-blind-index-0123456789abcdef"
	cfg.Security.KMSMasterKey = "prod-kms-master-key-0123456789ab"
	cfg.Security.JWTSecretKey = "prod-jwt-secret-0123456789abcdef"
	cfg.InternalHealthSecret = "prod-internal-health-secret"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production validation to reject OTP stub delivery")
	}
	cfg.OTP.StubDelivery = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
}

func TestBuildMySQLDSNEnforcesRuntimeSafety(t *testing.T) {
	cfg := DBPoolConfig{
		Host: "127.0.0.1", Port: "3306", User: "iam_app", Password: "pw", Name: "folksart_iam",
	}
	runtimeDSN := BuildMySQLDSN(cfg, false)
	if !strings.Contains(runtimeDSN, "multiStatements=false") || !strings.Contains(runtimeDSN, "loc=UTC") {
		t.Fatalf("unexpected runtime DSN: %s", runtimeDSN)
	}
	migDSN := BuildMySQLDSN(cfg, true)
	if !strings.Contains(migDSN, "multiStatements=true") {
		t.Fatalf("unexpected migration DSN: %s", migDSN)
	}
}

func TestEmptyEnvPasswordOverridesDotEnv(t *testing.T) {
	isolateLoggingConfig(t)
	dir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })

	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DB_PASSWORD=from_dotenv\nREDIS_SESSION_PASSWORD=redis_dotenv\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_PASSWORD", "")
	t.Setenv("REDIS_SESSION_PASSWORD", "")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MySQLPrimary.Password != "" || cfg.DBPassword != "" {
		t.Fatalf("expected explicit empty DB_PASSWORD to override .env, got %q", cfg.MySQLPrimary.Password)
	}
	if cfg.RedisSession.Password != "" {
		t.Fatalf("expected explicit empty REDIS_SESSION_PASSWORD to override .env, got %q", cfg.RedisSession.Password)
	}
}

func TestDefaultDBNameAndDSNSync(t *testing.T) {
	isolateLoggingConfig(t)
	dir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })

	for _, key := range []string{"DB_NAME", "DB_REPLICA_NAME", "DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD"} {
		t.Setenv(key, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MySQLPrimary.Name != "folksart_iam" || cfg.MySQLReplica.Name != "folksart_iam" {
		t.Fatalf("expected default DB_NAME=folksart_iam, got primary=%q replica=%q", cfg.MySQLPrimary.Name, cfg.MySQLReplica.Name)
	}
	runtimeDSN := BuildMySQLDSN(cfg.MySQLPrimary, false)
	for _, want := range []string{"folksart_iam", "charset=utf8mb4", "collation=utf8mb4_0900_ai_ci", "parseTime=true", "loc=UTC", "timeout=3s", "readTimeout=5s", "writeTimeout=5s", "multiStatements=false"} {
		if !strings.Contains(runtimeDSN, want) {
			t.Fatalf("runtime DSN missing %q: %s", want, runtimeDSN)
		}
	}
	migDSN := BuildMySQLDSN(cfg.MySQLPrimary, true)
	if !strings.Contains(migDSN, "multiStatements=true") {
		t.Fatalf("migration DSN missing multiStatements=true: %s", migDSN)
	}
}
