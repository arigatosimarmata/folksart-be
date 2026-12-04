package cmd

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"folksart-be/backend-golang/internal/logger"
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

	c := cron.New()

	// Example job: Run every minute
	_, err := c.AddFunc("* * * * *", func() {
		log.Println("[JOB] Heartbeat: Scheduler is active and processing tasks...")
	})
	if err != nil {
		return fmt.Errorf("schedule heartbeat job: %w", err)
	}

	// Example: Run at midnight for maintenance
	_, err = c.AddFunc("0 0 * * *", func() {
		log.Println("[JOB] Daily Maintenance: Cleaning up expired sessions and audit logs...")
		// Add cleanup logic here
	})
	if err != nil {
		return fmt.Errorf("schedule maintenance job: %w", err)
	}

	c.Start()
	log.Println("[SCHEDULER] Cron engine started successfully.")

	// Wait for termination signal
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
