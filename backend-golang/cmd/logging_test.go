package cmd

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/internal/logger"
)

func TestCommandFailureRestoresStandardLoggerAndClosesSink(t *testing.T) {
	dir := t.TempDir()
	t.Logf("Scratch directory (Go testing cleanup): %s", dir)
	saved := config.AppConfig
	t.Cleanup(func() { config.AppConfig = saved })
	config.AppConfig = config.Config{AppName: "command-test", LogDirectory: dir,
		LogToFile: true, LogLevel: "info", LogMaxSizeMB: 1, LogMaxBackups: 3,
		LogRetentionDays: 21, LogMaintenanceInterval: time.Hour}
	previous := log.Writer()
	failure := errors.New("expected command failure")
	result := withLogging("serve", func(l *logger.Logger) error {
		log.Print("legacy bootstrap log")
		l.Info("injected application log")
		return failure
	})
	if !errors.Is(result, failure) {
		t.Fatalf("command error lost: %v", result)
	}
	if log.Writer() != previous {
		t.Fatal("standard logger bridge not restored")
	}
	// A second command can acquire the stream after the failure path drains it.
	if err := withLogging("serve", func(_ *logger.Logger) error { return nil }); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "command-test-*.log"))
	if err != nil || len(files) != 1 {
		t.Fatalf("log files = %v, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"legacy bootstrap log", "injected application log", "expected command failure"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing command log %q", want)
		}
	}
}
