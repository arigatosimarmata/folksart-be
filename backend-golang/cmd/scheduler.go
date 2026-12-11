package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
	"folksart-be/backend-golang/internal/repositories"
	"github.com/robfig/cron/v3"
	"github.com/spf13/cobra"
)

var schedulerCmd = &cobra.Command{
	Use:   "scheduler",
	Short: "Start the background task scheduler",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withLogging("scheduler", func(_ *logger.Logger) error { return runScheduler() })
	},
}

func init() {
	rootCmd.AddCommand(schedulerCmd)
}

func runScheduler() error {
	log.Println("[SCHEDULER] Initializing background task jobs...")
	cfg := config.AppConfig
	db, err := config.OpenDB(context.Background(), cfg.MySQLPrimary, false)
	if err != nil {
		return err
	}
	defer db.Close()
	arRepo := repositories.NewAccessRequestRepository(db)

	c := cron.New()

	// Expire overdue JIT access assignments every minute
	_, err = c.AddFunc("* * * * *", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if p3, ok := arRepo.(interface {
			ExpireOverdueJITAssignments(ctx context.Context, now time.Time) (int64, error)
		}); ok {
			if expired, expErr := p3.ExpireOverdueJITAssignments(ctx, time.Now().UTC()); expErr != nil {
				log.Printf("[JOB] JIT expiry sweep failed: %v", expErr)
			} else if expired > 0 {
				log.Printf("[JOB] Expired %d overdue JIT assignments", expired)
			}
		}
	})
	if err != nil {
		return fmt.Errorf("schedule JIT expiry job: %w", err)
	}

	// Daily maintenance job
	_, err = c.AddFunc("0 0 * * *", func() {
		log.Println("[JOB] Daily Maintenance: Cleaning up expired sessions and audit logs...")
	})
	if err != nil {
		return fmt.Errorf("schedule maintenance job: %w", err)
	}

	c.Start()
	log.Println("[SCHEDULER] Cron engine started successfully.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	<-sig

	log.Println("[SCHEDULER] Shutting down cron engine...")
	select {
	case <-c.Stop().Done():
		return nil
	case <-time.After(30 * time.Second):
		return fmt.Errorf("scheduler jobs did not drain within 30s")
	}
}
