package clients

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// DEG-04: Synchronous OTP failover from Primary (503) to Backup (200) within a single request.
func TestFailoverOTPClient_DEG04(t *testing.T) {
	var primaryCalls, backupCalls atomic.Int32

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primarySrv.Close()

	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer backupSrv.Close()

	var attempts []string
	cli := NewFailoverOTPClient(nil, primarySrv.URL, backupSrv.URL, "key", 2*time.Second, false, func(provider, status string) {
		attempts = append(attempts, provider+":"+status)
	})

	if err := cli.SendOTP(context.Background(), "email", "alice@folksart.id", "123456", "register"); err != nil {
		t.Fatalf("expected backup failover to succeed, got %v", err)
	}
	if primaryCalls.Load() != 1 || backupCalls.Load() != 1 {
		t.Fatalf("expected 1 primary + 1 backup call, got %d / %d", primaryCalls.Load(), backupCalls.Load())
	}
	if len(attempts) != 2 || attempts[0] != "primary:failed" || attempts[1] != "backup:success" {
		t.Fatalf("unexpected failover attempts: %v", attempts)
	}
}
