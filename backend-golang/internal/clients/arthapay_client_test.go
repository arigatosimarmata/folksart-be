package clients

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestArthaPayClientCreateWallet(t *testing.T) {
	tests := []struct {
		name          string
		userID        string
		currency      string
		serverHandler http.HandlerFunc
		expectError   bool
	}{
		{
			name:     "Success provisioning",
			userID:   "usr-1001",
			currency: "USD",
			serverHandler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if r.Header.Get("Content-Type") != "application/json" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"success":true,"message":"Wallet created"}`))
			},
			expectError: false,
		},
		{
			name:        "Empty user ID",
			userID:      "",
			currency:    "USD",
			expectError: true,
		},
		{
			name:     "Server returned 500 internal error",
			userID:   "usr-1002",
			currency: "USD",
			serverHandler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"success":false,"message":"DB error"}`))
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var baseURL string
			if tt.serverHandler != nil {
				server := httptest.NewServer(tt.serverHandler)
				defer server.Close()
				baseURL = server.URL
			} else {
				baseURL = "http://invalid-url"
			}

			client := NewArthaPayClient(nil, baseURL)
			err := client.CreateWallet(context.Background(), tt.userID, tt.currency)
			if (err != nil) != tt.expectError {
				t.Fatalf("expected error: %v, got: %v", tt.expectError, err)
			}
		})
	}
}

func TestArthaPayClientContextTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewArthaPayClient(nil, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	err := client.CreateWallet(ctx, "usr-timeout", "USD")
	if err == nil {
		t.Errorf("expected context deadline exceeded error, got nil")
	}
}
