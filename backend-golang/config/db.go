package config

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

var DB *sql.DB

// BuildMySQLDSN formats a hardened MySQL 8 DSN enforcing UTC timestamps and strict timeouts.
// Runtime pools MUST set multiStatements=false; only migration CLI may set multiStatements=true.
func BuildMySQLDSN(cfg DBPoolConfig, multiStatements bool) string {
	params := url.Values{}
	params.Set("parseTime", "true")
	params.Set("loc", "UTC")
	params.Set("timeout", "3s")
	params.Set("readTimeout", "5s")
	params.Set("writeTimeout", "5s")
	params.Set("charset", "utf8mb4")
	params.Set("collation", "utf8mb4_0900_ai_ci")
	if multiStatements {
		params.Set("multiStatements", "true")
	} else {
		params.Set("multiStatements", "false")
	}
	if cfg.SSLMode != "" && cfg.SSLMode != "disable" {
		params.Set("tls", cfg.SSLMode)
	}
	return fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?%s",
		cfg.User, cfg.Password, cfg.Host, cfg.Port, cfg.Name, params.Encode())
}

// OpenDB opens and verifies a MySQL connection pool with spec-compliant timeouts and pool limits.
func OpenDB(ctx context.Context, cfg DBPoolConfig, multiStatements bool) (*sql.DB, error) {
	dsn := BuildMySQLDSN(cfg, multiStatements)

	var db *sql.DB
	var err error
	for i := 1; i <= 5; i++ {
		db, err = sql.Open("mysql", dsn)
		if err == nil {
			pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			err = db.PingContext(pingCtx)
			cancel()
			if err == nil {
				break
			}
		}
		if db != nil {
			_ = db.Close()
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("database ping aborted: %w", ctx.Err())
		}
		if i < 5 {
			time.Sleep(2 * time.Second)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("establish database pool: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 35
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 15
	}
	connMaxLifetime := cfg.ConnMaxLifetime
	if connMaxLifetime <= 0 {
		connMaxLifetime = 30 * time.Minute
	}
	connMaxIdle := cfg.ConnMaxIdleTime
	if connMaxIdle <= 0 {
		connMaxIdle = 5 * time.Minute
	}

	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(connMaxLifetime)
	db.SetConnMaxIdleTime(connMaxIdle)

	return db, nil
}

// InitDB initializes the primary MySQL connection pool using AppConfig.
func InitDB() (*sql.DB, error) {
	cfg := AppConfig.MySQLPrimary
	if cfg.Host == "" {
		cfg = DBPoolConfig{
			Host:     getEnv("DB_HOST", "localhost"),
			Port:     getEnv("DB_PORT", "3306"),
			User:     getEnv("DB_USER", "root"),
			Password: getEnvAllowEmpty("DB_PASSWORD", ""),
			Name:     getEnv("DB_NAME", "folksart_iam"),
			SSLMode:  getEnv("DB_SSL_MODE", "disable"),
		}
	}
	db, err := OpenDB(context.Background(), cfg, false)
	if err != nil {
		return nil, err
	}
	log.Println("[IAM-DB] MySQL Database connection verified and active!")
	DB = db
	return db, nil
}
