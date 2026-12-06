package cmd

import (
	"context"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/bootstrap"
	"folksart-be/backend-golang/internal/logger"
	"github.com/spf13/cobra"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the IAM Governance API server",
	RunE: func(cmd *cobra.Command, args []string) error {
		return withLogging("serve", runFiberServer)
	},
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

// @title IAM Governance API
// @version 1.0
// @description FolksArt IAM Identity Governance Suite API server.
// @host localhost:8080
// @schemes http https
// @BasePath /api/v1
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @securityDefinitions.apikey ApiKeyAuth
// @in header
// @name Authorization

func runFiberServer(appLogger *logger.Logger) error {
	app, err := bootstrap.New(context.Background(), config.AppConfig, appLogger)
	if err != nil {
		return err
	}
	return app.Run()
}
