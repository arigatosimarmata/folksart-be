package clients

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type otpTestTransport func(*http.Request) (*http.Response, error)

func (f otpTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestResendPrimaryOTP(t *testing.T) {
	for _, purpose := range []string{"register", "password_reset", "contact_change_email"} {
		t.Run(purpose, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: otpTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != resendEmailURL || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer resend-fixture" {
					t.Fatal("unexpected Resend endpoint or credentials")
				}
				var body struct {
					From, Subject, Text string
					To                  []string
				}
				defer r.Body.Close()
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body.From != "FolksArt <auth@example.test>" || len(body.To) != 1 || body.To[0] != "user@example.test" ||
					body.Subject == "" || strings.Contains(body.Subject, "012345") || !strings.Contains(body.Text, "012345") {
					t.Fatal("unexpected email payload")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"fixture"}`))}, nil
			})}
			otp := NewFailoverOTPClient(client, "", "https://unused.example.test", "", time.Second, false, nil).
				WithResendPrimary("resend-fixture", "FolksArt <auth@example.test>")
			if err := otp.SendOTP(t.Context(), "email", "user@example.test", "012345", purpose); err != nil || calls != 1 {
				t.Fatalf("expected one accepted email (calls=%d): %v", calls, err)
			}
		})
	}
}

func TestResendFailureAndPhoneUseHTTPBackup(t *testing.T) {
	for _, channel := range []string{"email", "phone"} {
		t.Run(channel, func(t *testing.T) {
			var calls []string
			client := &http.Client{Transport: otpTestTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				calls = append(calls, r.URL.Host)
				if r.URL.String() == resendEmailURL {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
				}
				if r.Header.Get("Authorization") != "Bearer backup-fixture" {
					t.Fatal("backup request used incorrect credentials")
				}
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["channel"] != channel || body["code"] != "012345" {
					t.Fatal("incorrect generic OTP payload")
				}
				return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
			})}
			otp := NewFailoverOTPClient(client, "", "https://backup.example.test", "", time.Second, false, nil).
				WithResendPrimary("resend-fixture", "auth@example.test").WithBackupAPIKey("backup-fixture")
			if err := otp.SendOTP(t.Context(), channel, "fixture", "012345", "register"); err != nil {
				t.Fatal(err)
			}
			want := "backup.example.test"
			if channel == "email" {
				want = "api.resend.com," + want
			}
			if strings.Join(calls, ",") != want {
				t.Fatalf("unexpected vendor calls: %v", calls)
			}
		})
	}
}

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
