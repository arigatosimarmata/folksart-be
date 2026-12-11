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
	backupAPIKey string
	resendAPIKey string
	resendFrom   string
	timeout      time.Duration
	stubDelivery bool
	onAttempt    func(provider, status string)
	stubSink     func(channel, destination, code, purpose string)
}

// WithResendPrimary configures direct email delivery via Resend. The optional
// HTTP backup can also handle phone delivery when Resend is the primary.
func (c *FailoverOTPClient) WithResendPrimary(apiKey, from string) *FailoverOTPClient {
	c.resendAPIKey, c.resendFrom = apiKey, from
	return c
}

func (c *FailoverOTPClient) WithBackupAPIKey(apiKey string) *FailoverOTPClient {
	if apiKey != "" {
		c.backupAPIKey = apiKey
	}
	return c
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
		httpClient = &http.Client{}
	}
	client := *httpClient
	// Do not forward OTP payloads or credentials to redirect targets.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &FailoverOTPClient{
		httpClient:   &client,
		primaryURL:   primaryURL,
		backupURL:    backupURL,
		apiKey:       apiKey,
		backupAPIKey: apiKey,
		timeout:      timeout,
		stubDelivery: stubDelivery,
		onAttempt:    onAttempt,
	}
}

func (c *FailoverOTPClient) SendOTP(ctx context.Context, channel, destination, code, purpose string) error {
	if c.stubDelivery && c.primaryURL == "" && c.backupURL == "" && c.resendAPIKey == "" {
		c.record("stub", "success")
		if c.stubSink != nil {
			c.stubSink(channel, destination, code, purpose)
		}
		return nil
	}
	if channel == "email" && c.resendAPIKey != "" {
		if err := c.sendResend(ctx, destination, code, purpose); err == nil {
			c.record("primary", "success")
			return nil
		}
		c.record("primary", "failed")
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
	return c.sendHTTPProviders(ctx, raw, "", c.record)
}

func (c *FailoverOTPClient) SendContactAlert(ctx context.Context, channel, destination, idempotencyKey string) error {
	const message = "Kontak akun FolksArt Anda telah berubah. Hubungi dukungan FolksArt jika Anda tidak melakukan perubahan ini."
	if channel == "email" && c.resendAPIKey != "" {
		if err := c.sendResendEmail(ctx, destination, "Perubahan kontak akun FolksArt", message, idempotencyKey); err == nil {
			return nil
		}
	}
	if c.stubDelivery && c.primaryURL == "" && c.backupURL == "" && c.resendAPIKey == "" {
		return nil
	}
	raw, err := json.Marshal(map[string]string{"channel": channel, "destination": destination, "purpose": "contact_change_alert", "message": message})
	if err != nil {
		return err
	}
	return c.sendHTTPProviders(ctx, raw, idempotencyKey, nil)
}

func (c *FailoverOTPClient) sendHTTPProviders(ctx context.Context, raw []byte, idempotencyKey string, record func(string, string)) error {
	if record == nil {
		record = func(string, string) {}
	}
	if c.primaryURL != "" {
		if err := c.dispatch(ctx, c.primaryURL, c.apiKey, raw, idempotencyKey, nil); err == nil {
			record("primary", "success")
			return nil
		}
		record("primary", "failed")
	}

	if c.backupURL != "" {
		if err := c.dispatch(ctx, c.backupURL, c.backupAPIKey, raw, idempotencyKey, nil); err == nil {
			record("backup", "success")
			return nil
		}
		record("backup", "failed")
	}

	return errors.New("all configured HTTP delivery providers failed")
}

func (c *FailoverOTPClient) dispatch(ctx context.Context, endpoint, apiKey string, body []byte, idempotencyKey string, checkResponse func(*http.Response) error) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("otp provider returned HTTP %d", resp.StatusCode)
	}
	if checkResponse != nil {
		return checkResponse(resp)
	}
	return nil
}

func (c *FailoverOTPClient) record(provider, status string) {
	if c.onAttempt != nil {
		c.onAttempt(provider, status)
	}
}
