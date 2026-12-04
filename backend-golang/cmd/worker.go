package cmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
)

var workerCmd = &cobra.Command{
	Use:   "worker",
	Short: "Start the asynchronous IAM background worker (Outbox, KYC AV, Audit Merkle)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withLogging("worker", runWorker)
	},
}

func init() {
	rootCmd.AddCommand(workerCmd)
}

func runWorker(appLogger *logger.Logger) error {
	cfg := config.AppConfig
	if err := cfg.Validate(); err != nil {
		return err
	}

	appLogger.Info("starting IAM background worker",
		zap.String("version", cfg.Version),
		zap.Duration("shutdown_timeout", cfg.Shutdown.WorkerTimeout))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Worker polling loops (Outbox Head-of-Line, KYC AV Scan, Audit Merkle) attach here in Phase 2/3.
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			drainCtx, cancel := context.WithTimeout(context.Background(), cfg.Shutdown.WorkerTimeout)
			defer cancel()
			appLogger.Info("worker received shutdown signal, draining in-flight jobs",
				zap.Time("deadline", time.Now().Add(cfg.Shutdown.WorkerTimeout)))
			<-drainCtx.Done()
			return nil
		case <-ticker.C:
			appLogger.Debug("worker heartbeat")
		}
	}
}
