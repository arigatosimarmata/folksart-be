package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCClient implements OIDC + PKCE (S256) authorization URL building and token exchange.
type OIDCClient struct {
	httpClient        *http.Client
	keys              sync.Map
	allowLoopbackHTTP bool
}

func NewOIDCClient(httpClient *http.Client) *OIDCClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &OIDCClient{httpClient: httpClient}
}

// WithAllowLoopbackHTTP permits plain HTTP OIDC endpoints strictly on localhost/127.0.0.1 for non-prod test fixtures.
func (c *OIDCClient) WithAllowLoopbackHTTP(allow bool) *OIDCClient {
	c.allowLoopbackHTTP = allow
	return c
}

func (c *OIDCClient) BuildAuthorizationURL(cfg *domain.TenantIDPConfig, redirectURI, state, codeChallenge, nonce string) (string, error) {
	if !c.validOIDCConfig(cfg) {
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

func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, cfg *domain.TenantIDPConfig, code, codeVerifier, redirectURI, nonce string) (*domain.OIDCUserInfo, error) {
	if !c.validOIDCConfig(cfg) {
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&tokenPayload); err != nil {
		return nil, fmt.Errorf("decode oidc token response: %w", err)
	}
	if tokenPayload.IDToken == "" {
		return nil, errors.New("missing id_token in oidc response")
	}

	return c.verify(ctx, cfg, tokenPayload.IDToken, nonce)
}

func (c *OIDCClient) validOIDCConfig(cfg *domain.TenantIDPConfig) bool {
	if cfg == nil || cfg.ClientID == "" {
		return false
	}
	for _, raw := range []string{cfg.IssuerURL, cfg.JWKSUri} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return false
		}
		if u.Scheme == "https" {
			continue
		}
		if c.allowLoopbackHTTP && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
			continue
		}
		return false
	}
	return true
}

func (c *OIDCClient) verify(ctx context.Context, cfg *domain.TenantIDPConfig, raw, nonce string) (*domain.OIDCUserInfo, error) {
	keys, ok := c.keys.Load(cfg.JWKSUri)
	if !ok {
		keyContext := oidc.ClientContext(ctx, c.httpClient)
		keys, _ = c.keys.LoadOrStore(cfg.JWKSUri, oidc.NewRemoteKeySet(keyContext, cfg.JWKSUri))
	}
	verifier := oidc.NewVerifier(cfg.IssuerURL, keys.(*oidc.RemoteKeySet), &oidc.Config{
		ClientID:             cfg.ClientID,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256},
	})
	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("validate OIDC ID token: %w", err)
	}
	if nonce == "" || token.Nonce != nonce {
		return nil, errors.New("OIDC nonce mismatch")
	}
	var claims struct {
		Email           string `json:"email"`
		Name            string `json:"name"`
		EmailVerified   bool   `json:"email_verified"`
		AuthorizedParty string `json:"azp"`
	}
	if err := token.Claims(&claims); err != nil {
		return nil, fmt.Errorf("read verified OIDC claims: %w", err)
	}
	if (len(token.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != cfg.ClientID {
		return nil, errors.New("OIDC authorized party mismatch")
	}
	email := strings.TrimSpace(claims.Email)
	if token.Subject == "" || email == "" || !claims.EmailVerified {
		return nil, errors.New("OIDC requires a subject and verified email")
	}
	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = email
	}
	return &domain.OIDCUserInfo{Subject: token.Subject, Email: email, Name: name, EmailVerified: true}, nil
}
