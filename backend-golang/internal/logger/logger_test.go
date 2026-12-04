package logger

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/ctxutil"
)

func TestLoggerContextAndShutdown(t *testing.T) {
	opts := testOptions(t)
	l, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	l.For(ctxutil.WithRequestID(context.Background(), "request-123")).Info("complete")
	path := l.file.file.Name()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.done:
	default:
		t.Fatal("maintenance worker still running")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatal(err)
	}
	if entry["request_id"] != "request-123" || entry["message"] != "complete" {
		t.Fatalf("entry = %v", entry)
	}
	// The command can restart only after the original sink releases ownership.
	next, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLoggerRejectsInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*Options)
	}{
		{"level", func(o *Options) { o.Level = "invalid" }},
		{"no-output", func(o *Options) { o.ToFile = false }},
		{"size", func(o *Options) { o.MaxSizeMB = 0 }},
		{"retention", func(o *Options) { o.RetentionDays = -1 }},
		{"backups", func(o *Options) { o.MaxBackups = 0 }},
		{"interval", func(o *Options) { o.MaintenanceInterval = 0 }},
		{"path-traversal", func(o *Options) { o.AppName = "../other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions(t)
			tc.modify(&opts)
			if l, err := New(opts); err == nil {
				l.Close()
				t.Fatal("invalid logging configuration accepted")
			}
		})
	}
}

func TestStartupRetentionWithoutTraffic(t *testing.T) {
	opts := testOptions(t)
	path := filepath.Join(opts.Directory, opts.AppName+"-"+time.Now().AddDate(0, 0, -30).Format("2006-01-02")+".log")
	if err := os.WriteFile(path, []byte("expired"), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup retained expired archive: %v", err)
	}
}
