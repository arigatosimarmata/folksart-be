package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	UserID   string `json:"userId"`
	Currency string `json:"currency"`
}

// NewArthaPayClient initializes an outbound adapter client implementing domain.WalletClient
func NewArthaPayClient(httpClient *http.Client, baseURL string) domain.WalletClient {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: defaultHTTPTimeout,
		}
	}
	return &arthaPayClient{
		httpClient: httpClient,
		baseURL:    baseURL,
	}
}

func (c *arthaPayClient) CreateWallet(ctx context.Context, userID, currency string) error {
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
