package cmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/logger"
	"folksart-be/backend-golang/internal/repositories"
	"folksart-be/backend-golang/internal/usecases"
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

	db, err := config.OpenDB(context.Background(), cfg.MySQLPrimary, false)
	if err != nil {
		return err
	}
	defer db.Close()

	outboxRepo := repositories.NewOutboxRepository(db)
	userRepo := repositories.NewUserRepositoryWithBlindIndex(db, []byte(cfg.Security.BlindIndexKey))
	arthaPay := clients.NewArthaPayClient(nil, cfg.ArthaPayBaseURL)
	walletOutbox := usecases.NewWalletOutboxUsecase(outboxRepo, userRepo.(domain.UserAccountLifecycleRepository), arthaPay)

	appLogger.Info("starting IAM background worker",
		zap.String("version", cfg.Version),
		zap.Duration("shutdown_timeout", cfg.Shutdown.WorkerTimeout))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			appLogger.Info("worker received shutdown signal, draining completed")
			return nil
		case <-ticker.C:
			batchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			for range 10 {
				found, procErr := walletOutbox.ProcessNext(batchCtx, "iam-worker")
				if procErr != nil {
					appLogger.Warn("wallet outbox worker deferred event", zap.Error(procErr))
					break
				}
				if !found {
					break
				}
			}
			cancel()
		}
	}
}
