package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type DBPoolConfig struct {
	Host            string
	Port            string
	User            string
	Password        string
	Name            string
	SSLMode         string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
}

type RedisConfig struct {
	Addr         string
	Password     string
	DB           int
	PoolSize     int
	MinIdleConns int
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
}

type SecurityConfig struct {
	JWTSecretKey            string
	PepperVersion           string
	TokenPepperV1           string
	TokenPepperPrev         string
	BlindIndexKey           string
	KMSMasterKey            string
	PhantomJWTKeyID         string
	PhantomJWTPrivateKeyHex string
	Argon2MemoryKiB         uint32
	Argon2Iterations        uint32
	Argon2Parallelism       uint8
	Argon2MaxConcurrency    int
	DefaultTenantSlug       string
	AccessTokenTTL          time.Duration
	RefreshIdleTTL          time.Duration
	RefreshAbsoluteTTL      time.Duration
	RTRGraceWindow          time.Duration
	LimitedRevokeTTL        time.Duration
	LimitedRevokeDailyMax   int
	CoolingOffDuration      time.Duration
	MaxLoginFailures        int
	LockoutDuration         time.Duration
}

type ShutdownConfig struct {
	DrainWait     time.Duration
	HTTPTimeout   time.Duration
	WorkerTimeout time.Duration
}

type OTPConfig struct {
	PrimaryURL   string
	BackupURL    string
	APIKey       string
	Timeout      time.Duration
	StubDelivery bool
}

type Config struct {
	Port                   string
	MetricsPort            string
	Environment            string
	AppName                string
	Version                string
	CORSAllowedOrigins     string
	ArthaPayBaseURL        string
	InternalHealthSecret   string
	RedisWarmupMode        bool
	LogToStdout            bool
	LogToFile              bool
	LogRetentionDays       int
	LogLevel               string
	LogDirectory           string
	LogMaxSizeMB           int
	LogMaxBackups          int
	LogCompress            bool
	LogMaintenanceInterval time.Duration

	// Backward-compatible DB scalar fields kept for legacy callers during transition.
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	DBSSLMode  string

	// Backward-compatible JWT field kept for legacy tests.
	JWTSecretKey string

	MySQLPrimary DBPoolConfig
	MySQLReplica DBPoolConfig
	RedisSession RedisConfig
	RedisAuthZ   RedisConfig
	Security     SecurityConfig
	Shutdown     ShutdownConfig
	OTP          OTPConfig
}

var AppConfig Config

// Load loads configuration from optional .env and environment variables without
// relying on global state in downstream components.
func Load() (Config, error) {
	viper.SetConfigFile(".env")
	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("read .env configuration: %w", err)
		}
	}

	jwtSecret := getEnv("JWT_SECRET", "")
	if jwtSecret == "" {
		jwtSecret = getEnv("JWT_SECRET_KEY", "default_secret_key_for_development_only")
	}

	primaryDB := DBPoolConfig{
		Host:            getEnv("DB_HOST", "localhost"),
		Port:            getEnv("DB_PORT", "3306"),
		User:            getEnv("DB_USER", "root"),
		Password:        getEnvAllowEmpty("DB_PASSWORD", ""),
		Name:            getEnv("DB_NAME", "iam_governance"),
		SSLMode:         getEnv("DB_SSL_MODE", "disable"),
		MaxOpenConns:    getEnvInt("DB_MAX_OPEN_CONNS", 35),
		MaxIdleConns:    getEnvInt("DB_MAX_IDLE_CONNS", 15),
		ConnMaxLifetime: getEnvDuration("DB_CONN_MAX_LIFETIME", 30*time.Minute),
		ConnMaxIdleTime: getEnvDuration("DB_CONN_MAX_IDLE_TIME", 5*time.Minute),
	}

	replicaDB := DBPoolConfig{
		Host:            getEnv("DB_REPLICA_HOST", ""),
		Port:            getEnv("DB_REPLICA_PORT", primaryDB.Port),
		User:            getEnv("DB_REPLICA_USER", primaryDB.User),
		Password:        getEnvAllowEmpty("DB_REPLICA_PASSWORD", primaryDB.Password),
		Name:            getEnv("DB_REPLICA_NAME", primaryDB.Name),
		SSLMode:         getEnv("DB_REPLICA_SSL_MODE", primaryDB.SSLMode),
		MaxOpenConns:    getEnvInt("DB_REPLICA_MAX_OPEN_CONNS", 25),
		MaxIdleConns:    getEnvInt("DB_REPLICA_MAX_IDLE_CONNS", 10),
		ConnMaxLifetime: getEnvDuration("DB_REPLICA_CONN_MAX_LIFETIME", 30*time.Minute),
		ConnMaxIdleTime: getEnvDuration("DB_REPLICA_CONN_MAX_IDLE_TIME", 5*time.Minute),
	}

	cfg := Config{
		Port:                 getEnv("PORT", "8080"),
		MetricsPort:          getEnv("METRICS_PORT", "9090"),
		Environment:          getEnv("ENVIRONMENT", "development"),
		AppName:              getEnv("APP_NAME", "iam-governance"),
		Version:              getEnv("APP_VERSION", "v1.0.0"),
		CORSAllowedOrigins:   getEnv("CORS_ALLOWED_ORIGINS", "*"),
		ArthaPayBaseURL:      getEnv("ARTHAPAY_BASE_URL", "http://localhost:8080"),
		InternalHealthSecret: getEnv("INTERNAL_HEALTH_SECRET", "dev-internal-health-secret"),
		RedisWarmupMode:      getEnvBool("REDIS_WARMUP_MODE", false),
		LogLevel:             getEnv("LOG_LEVEL", "info"),
		LogDirectory:         getEnv("LOG_DIRECTORY", "logs"),
		DBHost:               primaryDB.Host,
		DBPort:               primaryDB.Port,
		DBUser:               primaryDB.User,
		DBPassword:           primaryDB.Password,
		DBName:               primaryDB.Name,
		DBSSLMode:            primaryDB.SSLMode,
		JWTSecretKey:         jwtSecret,
		MySQLPrimary:         primaryDB,
		MySQLReplica:         replicaDB,
		RedisSession: RedisConfig{
			Addr:         getEnv("REDIS_SESSION_ADDR", "127.0.0.1:6379"),
			Password:     getEnvAllowEmpty("REDIS_SESSION_PASSWORD", ""),
			DB:           getEnvInt("REDIS_SESSION_DB", 0),
			PoolSize:     getEnvInt("REDIS_SESSION_POOL_SIZE", 50),
			MinIdleConns: getEnvInt("REDIS_SESSION_MIN_IDLE_CONNS", 10),
			DialTimeout:  getEnvDuration("REDIS_SESSION_DIAL_TIMEOUT", 2*time.Second),
			ReadTimeout:  getEnvDuration("REDIS_SESSION_READ_TIMEOUT", 500*time.Millisecond),
			WriteTimeout: getEnvDuration("REDIS_SESSION_WRITE_TIMEOUT", 500*time.Millisecond),
		},
		RedisAuthZ: RedisConfig{
			Addr:         getEnv("REDIS_AUTHZ_ADDR", getEnv("REDIS_SESSION_ADDR", "127.0.0.1:6380")),
			Password:     getEnvAllowEmpty("REDIS_AUTHZ_PASSWORD", ""),
			DB:           getEnvInt("REDIS_AUTHZ_DB", 0),
			PoolSize:     getEnvInt("REDIS_AUTHZ_POOL_SIZE", 50),
			MinIdleConns: getEnvInt("REDIS_AUTHZ_MIN_IDLE_CONNS", 10),
			DialTimeout:  getEnvDuration("REDIS_AUTHZ_DIAL_TIMEOUT", 1*time.Second),
			ReadTimeout:  getEnvDuration("REDIS_AUTHZ_READ_TIMEOUT", 300*time.Millisecond),
			WriteTimeout: getEnvDuration("REDIS_AUTHZ_WRITE_TIMEOUT", 300*time.Millisecond),
		},
		Security: SecurityConfig{
			JWTSecretKey:            jwtSecret,
			PepperVersion:           getEnv("TOKEN_PEPPER_VERSION", "v1"),
			TokenPepperV1:           getEnv("TOKEN_PEPPER_V1", "dev-opaque-token-pepper-v1-32bytes!"),
			TokenPepperPrev:         getEnv("TOKEN_PEPPER_PREV", ""),
			BlindIndexKey:           getEnv("BLIND_INDEX_KEY", "dev-blind-index-hmac-key-32bytes!!"),
			KMSMasterKey:            getEnv("KMS_MASTER_KEY", "dev-local-kms-master-key-32-bytes!"),
			PhantomJWTKeyID:         getEnv("PHANTOM_JWT_KID", "phantom-ed25519-v1"),
			PhantomJWTPrivateKeyHex: getEnv("PHANTOM_JWT_PRIVATE_KEY_HEX", ""),
			Argon2MemoryKiB:         uint32(getEnvInt("ARGON2_MEMORY_KIB", 65536)),
			Argon2Iterations:        uint32(getEnvInt("ARGON2_ITERATIONS", 3)),
			Argon2Parallelism:       uint8(getEnvInt("ARGON2_PARALLELISM", 2)),
			Argon2MaxConcurrency:    getEnvInt("ARGON2_MAX_CONCURRENCY", 8),
			DefaultTenantSlug:       getEnv("DEFAULT_TENANT_SLUG", "folksart_consumer"),
			AccessTokenTTL:          getEnvDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshIdleTTL:          getEnvDuration("REFRESH_IDLE_TTL", 7*24*time.Hour),
			RefreshAbsoluteTTL:      getEnvDuration("REFRESH_ABSOLUTE_TTL", 30*24*time.Hour),
			RTRGraceWindow:          getEnvDuration("RTR_GRACE_WINDOW", 10*time.Second),
			LimitedRevokeTTL:        getEnvDuration("LIMITED_REVOKE_TTL", 3*time.Minute),
			LimitedRevokeDailyMax:   getEnvInt("LIMITED_REVOKE_DAILY_MAX", 3),
			CoolingOffDuration:      getEnvDuration("COOLING_OFF_DURATION", 24*time.Hour),
			MaxLoginFailures:        getEnvInt("MAX_LOGIN_FAILURES", 5),
			LockoutDuration:         getEnvDuration("LOCKOUT_DURATION", 15*time.Minute),
		},
		Shutdown: ShutdownConfig{
			DrainWait:     getEnvDuration("SHUTDOWN_DRAIN_WAIT", 3*time.Second),
			HTTPTimeout:   getEnvDuration("SHUTDOWN_HTTP_TIMEOUT", 15*time.Second),
			WorkerTimeout: getEnvDuration("SHUTDOWN_WORKER_TIMEOUT", 10*time.Second),
		},
		OTP: OTPConfig{
			PrimaryURL:   getEnv("OTP_PRIMARY_URL", ""),
			BackupURL:    getEnv("OTP_BACKUP_URL", ""),
			APIKey:       getEnv("OTP_API_KEY", ""),
			Timeout:      getEnvDuration("OTP_TIMEOUT", 3*time.Second),
			StubDelivery: getEnvBool("OTP_STUB_DELIVERY", true),
		},
	}

	if err := loadLoggingConfig(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadConfig loads configuration into AppConfig for Cobra commands.
func LoadConfig() error {
	cfg, err := Load()
	if err != nil {
		return err
	}
	AppConfig = cfg
	return nil
}

// Validate performs fail-fast startup validation across critical dependencies
// and security parameters before opening external network ports.
func (c Config) Validate() error {
	if strings.TrimSpace(c.MySQLPrimary.Host) == "" || strings.TrimSpace(c.MySQLPrimary.Name) == "" {
		return errors.New("DB_HOST and DB_NAME must be configured")
	}
	if strings.TrimSpace(c.RedisSession.Addr) == "" || strings.TrimSpace(c.RedisAuthZ.Addr) == "" {
		return errors.New("REDIS_SESSION_ADDR and REDIS_AUTHZ_ADDR must be configured")
	}
	if c.LogToFile && c.LogRetentionDays < 1 {
		return errors.New("LOG_RETENTION_DAYS must be >= 1")
	}
	if c.Security.Argon2MemoryKiB < 1024 || c.Security.Argon2Iterations < 1 || c.Security.Argon2Parallelism < 1 || c.Security.Argon2MaxConcurrency < 1 {
		return errors.New("Argon2id parameters and concurrency bulkhead must be positive")
	}
	if strings.TrimSpace(c.Security.DefaultTenantSlug) == "" {
		return errors.New("DEFAULT_TENANT_SLUG must be configured")
	}
	if strings.EqualFold(c.Environment, "production") {
		if strings.TrimSpace(c.CORSAllowedOrigins) == "" || strings.TrimSpace(c.CORSAllowedOrigins) == "*" {
			return errors.New("CORS_ALLOWED_ORIGINS cannot be empty or wildcard '*' in production")
		}
		if c.Security.TokenPepperV1 == "" || strings.HasPrefix(c.Security.TokenPepperV1, "dev-") {
			return errors.New("TOKEN_PEPPER_V1 must be set to a production secret")
		}
		if c.Security.BlindIndexKey == "" || strings.HasPrefix(c.Security.BlindIndexKey, "dev-") {
			return errors.New("BLIND_INDEX_KEY must be set to a production secret")
		}
		if c.Security.KMSMasterKey == "" || strings.HasPrefix(c.Security.KMSMasterKey, "dev-") {
			return errors.New("KMS_MASTER_KEY must be set to a production secret")
		}
		if c.Security.JWTSecretKey == "" || c.Security.JWTSecretKey == "default_secret_key_for_development_only" {
			return errors.New("JWT_SECRET must be set to a production secret")
		}
		if c.OTP.StubDelivery && c.OTP.PrimaryURL == "" {
			return errors.New("OTP_STUB_DELIVERY must be disabled and an OTP provider configured in production")
		}
		if c.InternalHealthSecret == "" || strings.HasPrefix(c.InternalHealthSecret, "dev-") {
			return errors.New("INTERNAL_HEALTH_SECRET must be set in production")
		}
	}
	return nil
}

func loadLoggingConfig(cfg *Config) error {
	for _, field := range []struct {
		key      string
		value    *bool
		fallback bool
	}{
		{"LOG_TO_STDOUT", &cfg.LogToStdout, true},
		{"LOG_TO_FILE", &cfg.LogToFile, true},
	} {
		raw := getEnv(field.key, strconv.FormatBool(field.fallback))
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("%s must be a boolean", field.key)
		}
		*field.value = value
	}
	if !cfg.LogToFile {
		return nil
	}
	compress, err := strconv.ParseBool(getEnv("LOG_COMPRESS", "true"))
	if err != nil {
		return errors.New("LOG_COMPRESS must be a boolean")
	}
	cfg.LogCompress = compress
	for _, field := range []struct {
		key      string
		value    *int
		fallback int
		maximum  int
	}{
		{"LOG_RETENTION_DAYS", &cfg.LogRetentionDays, 7, 36500},
		{"LOG_MAX_SIZE_MB", &cfg.LogMaxSizeMB, 100, 1048576},
		{"LOG_MAX_BACKUPS", &cfg.LogMaxBackups, 14, 1000000},
	} {
		value, err := strconv.Atoi(getEnv(field.key, strconv.Itoa(field.fallback)))
		if err != nil || value < 1 || value > field.maximum {
			return fmt.Errorf("%s must be between 1 and %d", field.key, field.maximum)
		}
		*field.value = value
	}
	interval, err := time.ParseDuration(getEnv("LOG_MAINTENANCE_INTERVAL", "1m"))
	if err != nil || interval < time.Second || interval > 24*time.Hour {
		return errors.New("LOG_MAINTENANCE_INTERVAL must be between 1s and 24h")
	}
	cfg.LogMaintenanceInterval = interval
	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	if value := viper.GetString(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAllowEmpty(key, defaultValue string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	if viper.IsSet(key) {
		return viper.GetString(key)
	}
	return defaultValue
}

func getEnvBool(key string, defaultValue bool) bool {
	val := getEnv(key, "")
	if val == "" {
		return defaultValue
	}
	parsed, err := strconv.ParseBool(val)
	if err != nil {
		return defaultValue
	}
	return parsed
}

func getEnvInt(key string, defaultValue int) int {
	val := getEnv(key, "")
	if val == "" {
		return defaultValue
	}
	parsed, err := strconv.Atoi(val)
	if err != nil {
		return defaultValue
	}
	return parsed
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	val := getEnv(key, "")
	if val == "" {
		return defaultValue
	}
	parsed, err := time.ParseDuration(val)
	if err != nil {
		return defaultValue
	}
	return parsed
}
