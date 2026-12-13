package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

const (
	defaultHTTPTimeout = 10 * time.Second
	contentTypeJSON    = "application/json"
	provisionEndpoint  = "/api/v1/wallet/provision"
)

type arthaPayClient struct {
	httpClient *http.Client
	baseURL    string
}

type provisionWalletRequest struct {
	TenantID string `json:"tenantId,omitempty"`
	UserID   string `json:"userId"`
	Currency string `json:"currency"`
}

// NewArthaPayClient initializes an outbound adapter client implementing domain.ArthaPayClient.
func NewArthaPayClient(httpClient *http.Client, baseURL string) domain.ArthaPayClient {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: defaultHTTPTimeout,
		}
	}
	return &arthaPayClient{
		httpClient: httpClient,
		baseURL:    strings.TrimRight(baseURL, "/"),
	}
}

// IsConfigured reports whether an ArthaPay outbound base URL is configured.
func (c *arthaPayClient) IsConfigured() bool {
	return c != nil && strings.TrimSpace(c.baseURL) != ""
}

func (c *arthaPayClient) CreateWallet(ctx context.Context, userID, currency string) error {
	if c.baseURL == "" {
		return fmt.Errorf("ARTHAPAY_BASE_URL is not configured")
	}
	if userID == "" {
		return fmt.Errorf("userId is required for wallet provisioning")
	}
	if currency == "" {
		currency = "USD"
	}

	payload := provisionWalletRequest{
		UserID:   userID,
		Currency: currency,
	}

	reqBody, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal wallet provisioning payload: %w", err)
	}

	targetURL := fmt.Sprintf("%s%s", c.baseURL, provisionEndpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return fmt.Errorf("failed to create wallet provisioning request: %w", err)
	}

	req.Header.Set("Content-Type", contentTypeJSON)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("wallet provisioning service unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("wallet provisioning failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	return nil
}

func (c *arthaPayClient) ProvisionWallet(ctx context.Context, tenantID, userID, idempotencyKey, currency string) (string, bool, error) {
	if strings.TrimSpace(userID) == "" {
		return "", false, fmt.Errorf("userId is required for wallet provisioning")
	}
	if c.baseURL == "" {
		return "", true, fmt.Errorf("ARTHAPAY_BASE_URL is not configured")
	}
	if currency == "" {
		currency = "IDR"
	}
	reqBody, err := json.Marshal(provisionWalletRequest{
		TenantID: tenantID,
		UserID:   userID,
		Currency: currency,
	})
	if err != nil {
		return "", false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/wallet/provision", bytes.NewReader(reqBody))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", contentTypeJSON)
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", true, fmt.Errorf("arthapay provision request ambiguous/unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout {
		return "", true, fmt.Errorf("arthapay ambiguous status %d: %s", resp.StatusCode, string(raw))
	}
	if resp.StatusCode >= 400 {
		return "", false, fmt.Errorf("arthapay rejected provision status %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		WalletRef string `json:"walletRef"`
		WalletID  string `json:"wallet_ref"`
		Data      struct {
			WalletRef string `json:"walletRef"`
			WalletID  string `json:"wallet_ref"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &parsed)
	ref := firstNonEmptyStr(parsed.WalletRef, parsed.WalletID, parsed.Data.WalletRef, parsed.Data.WalletID)
	if ref == "" {
		ref = "wallet_" + userID
	}
	return ref, false, nil
}

func (c *arthaPayClient) GetWalletStatus(ctx context.Context, userID string) (bool, string, error) {
	if c.baseURL == "" {
		return false, "", fmt.Errorf("ARTHAPAY_BASE_URL is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/wallet/status/"+userID, nil)
	if err != nil {
		return false, "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, "", nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return false, "", fmt.Errorf("arthapay wallet status error %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Exists    bool   `json:"exists"`
		WalletRef string `json:"walletRef"`
		WalletID  string `json:"wallet_ref"`
		Data      struct {
			Exists    bool   `json:"exists"`
			WalletRef string `json:"walletRef"`
			WalletID  string `json:"wallet_ref"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &parsed)
	ref := firstNonEmptyStr(parsed.WalletRef, parsed.WalletID, parsed.Data.WalletRef, parsed.Data.WalletID)
	exists := parsed.Exists || parsed.Data.Exists || ref != ""
	return exists, ref, nil
}

func (c *arthaPayClient) CheckClosureEligibility(ctx context.Context, userID string) (bool, string, error) {
	if c.baseURL == "" {
		return false, "", fmt.Errorf("ARTHAPAY_BASE_URL is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/account/closure-eligibility/"+userID, nil)
	if err != nil {
		return false, "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, "", fmt.Errorf("arthapay closure check unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 500 {
		return false, "", fmt.Errorf("arthapay closure check error %d", resp.StatusCode)
	}
	var parsed struct {
		Eligible bool   `json:"eligible"`
		Reason   string `json:"reason"`
		Data     struct {
			Eligible bool   `json:"eligible"`
			Reason   string `json:"reason"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false, "", fmt.Errorf("invalid arthapay closure eligibility payload")
	}
	eligible := parsed.Eligible || parsed.Data.Eligible
	reason := firstNonEmptyStr(parsed.Reason, parsed.Data.Reason)
	if !eligible && reason == "" {
		reason = "Wallet balance or pending transactions prevent closure"
	}
	return eligible, reason, nil
}

func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
