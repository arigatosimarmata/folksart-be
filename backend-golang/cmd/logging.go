package cmd

import (
	"errors"
	"fmt"
	"log"
	"os"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
	"go.uber.org/zap"
)

// withLogging scopes the existing standard logger bridge to the command.
// Application components receive the logger directly; no Zap globals are set.
func withLogging(command string, run func(*logger.Logger) error) (result error) {
	cfg := config.AppConfig
	name := cfg.AppName
	if command != "serve" {
		name += "-" + command
	}
	l, err := logger.New(logger.Options{
		AppName:             name,
		ServiceName:         cfg.AppName,
		Environment:         cfg.Environment,
		Directory:           cfg.LogDirectory,
		ToStdout:            cfg.LogToStdout,
		ToFile:              cfg.LogToFile,
		Level:               cfg.LogLevel,
		RetentionDays:       cfg.LogRetentionDays,
		MaxSizeMB:           cfg.LogMaxSizeMB,
		MaxBackups:          cfg.LogMaxBackups,
		Compress:            cfg.LogCompress,
		MaintenanceInterval: cfg.LogMaintenanceInterval,
	})
	if err != nil {
		return fmt.Errorf("initialize logging: %w", err)
	}
	restore := zap.RedirectStdLog(l.Logger)
	defer func() {
		restore()
		if err := l.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "[LOGGING] shutdown failed: %v\n", err)
			result = errors.Join(result, fmt.Errorf("close logging: %w", err))
		}
	}()
	result = run(l)
	if result != nil {
		log.Printf("[%s] command failed: %v", command, result)
	}
	return result
}
