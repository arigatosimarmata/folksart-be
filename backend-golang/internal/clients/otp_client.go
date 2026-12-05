package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// FailoverOTPClient delivers OTP codes synchronously using Primary -> Backup vendor failover (DEG-04).
// Plaintext OTP codes are only transmitted in-flight over TLS and never logged or stored in outbox.
type FailoverOTPClient struct {
	httpClient   *http.Client
	primaryURL   string
	backupURL    string
	apiKey       string
	stubDelivery bool
	onAttempt    func(provider, status string)
	stubSink     func(channel, destination, code, purpose string)
}

// WithStubSink lets non-production environments surface the OTP in stub mode (no providers configured).
func (c *FailoverOTPClient) WithStubSink(sink func(channel, destination, code, purpose string)) *FailoverOTPClient {
	c.stubSink = sink
	return c
}

func NewFailoverOTPClient(httpClient *http.Client, primaryURL, backupURL, apiKey string, timeout time.Duration, stubDelivery bool, onAttempt func(provider, status string)) *FailoverOTPClient {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	return &FailoverOTPClient{
		httpClient:   httpClient,
		primaryURL:   primaryURL,
		backupURL:    backupURL,
		apiKey:       apiKey,
		stubDelivery: stubDelivery,
		onAttempt:    onAttempt,
	}
}

func (c *FailoverOTPClient) SendOTP(ctx context.Context, channel, destination, code, purpose string) error {
	if c.stubDelivery && c.primaryURL == "" && c.backupURL == "" {
		c.record("stub", "success")
		if c.stubSink != nil {
			c.stubSink(channel, destination, code, purpose)
		}
		return nil
	}

	payload := map[string]string{
		"channel":     channel,
		"destination": destination,
		"code":        code,
		"purpose":     purpose,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	if c.primaryURL != "" {
		if err := c.dispatch(ctx, "primary", c.primaryURL, raw); err == nil {
			c.record("primary", "success")
			return nil
		}
		c.record("primary", "failed")
	}

	if c.backupURL != "" {
		if err := c.dispatch(ctx, "backup", c.backupURL, raw); err == nil {
			c.record("backup", "success")
			return nil
		}
		c.record("backup", "failed")
	}

	return errors.New("all synchronous OTP providers failed")
}

func (c *FailoverOTPClient) dispatch(ctx context.Context, _ string, endpoint string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("otp provider returned HTTP %d", resp.StatusCode)
}

func (c *FailoverOTPClient) record(provider, status string) {
	if c.onAttempt != nil {
		c.onAttempt(provider, status)
	}
}
