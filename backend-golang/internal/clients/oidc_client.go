package clients

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

// OIDCClient implements OIDC + PKCE (S256) authorization URL building and token exchange.
type OIDCClient struct {
	httpClient *http.Client
}

func NewOIDCClient(httpClient *http.Client) *OIDCClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &OIDCClient{httpClient: httpClient}
}

func (c *OIDCClient) BuildAuthorizationURL(cfg *domain.TenantIDPConfig, redirectURI, state, codeChallenge, nonce string) (string, error) {
	if cfg == nil || cfg.IssuerURL == "" {
		return "", errors.New("tenant OIDC configuration is incomplete")
	}
	authEndpoint := strings.TrimRight(cfg.IssuerURL, "/") + "/authorize"
	u, err := url.Parse(authEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse OIDC issuer URL: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, cfg *domain.TenantIDPConfig, code, codeVerifier, redirectURI string) (*domain.OIDCUserInfo, error) {
	if cfg == nil || cfg.IssuerURL == "" {
		return nil, errors.New("tenant OIDC configuration is incomplete")
	}
	tokenEndpoint := strings.TrimRight(cfg.IssuerURL, "/") + "/token"

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", cfg.ClientID)
	form.Set("code_verifier", codeVerifier)
	if cfg.ClientSecretEnc != "" {
		form.Set("client_secret", cfg.ClientSecretEnc)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc token exchange: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tokenPayload struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenPayload); err != nil {
		return nil, fmt.Errorf("decode oidc token response: %w", err)
	}
	if tokenPayload.IDToken == "" {
		return nil, errors.New("missing id_token in oidc response")
	}

	claims, err := parseJWTClaimsUnverifiedPayload(tokenPayload.IDToken)
	if err != nil {
		return nil, err
	}
	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	emailVerified, _ := claims["email_verified"].(bool)
	if sub == "" || email == "" {
		return nil, errors.New("id_token missing required sub or email claim")
	}
	if name == "" {
		name = email
	}
	return &domain.OIDCUserInfo{
		Subject:       sub,
		Email:         email,
		Name:          name,
		EmailVerified: emailVerified,
	}, nil
}

func parseJWTClaimsUnverifiedPayload(jwtToken string) (map[string]any, error) {
	parts := strings.Split(jwtToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode id_token payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal id_token claims: %w", err)
	}
	return claims, nil
}
