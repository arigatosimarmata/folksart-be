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

const (
	discoveryTTL     = 15 * time.Minute
	discoveryTimeout = 2 * time.Second
)

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcDiscoveryEntry struct {
	doc       oidcDiscoveryDoc
	fetchedAt time.Time
}

// OIDCClient implements OIDC Discovery, PKCE (S256) authorization URL building, and token exchange.
type OIDCClient struct {
	httpClient        *http.Client
	keys              sync.Map
	discovery         sync.Map
	allowLoopbackHTTP bool
}

func NewOIDCClient(httpClient *http.Client) *OIDCClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	client := *httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &OIDCClient{httpClient: &client}
}

// WithAllowLoopbackHTTP permits plain HTTP OIDC endpoints strictly on localhost/127.0.0.1 for non-prod test fixtures.
func (c *OIDCClient) WithAllowLoopbackHTTP(allow bool) *OIDCClient {
	c.allowLoopbackHTTP = allow
	return c
}

// BuildAuthorizationURL resolves the provider's authorization endpoint via OIDC Discovery and attaches PKCE parameters.
func (c *OIDCClient) BuildAuthorizationURL(ctx context.Context, cfg *domain.TenantIDPConfig, redirectURI, state, codeChallenge, nonce string) (string, error) {
	if !c.validOIDCConfig(cfg) {
		return "", errors.New("tenant OIDC configuration is incomplete")
	}
	doc, err := c.resolveEndpoints(ctx, cfg)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse OIDC authorization endpoint: %w", err)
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

// ExchangeAndVerify resolves the token/JWKS endpoints, exchanges the authorization code, and verifies ID token claims.
func (c *OIDCClient) ExchangeAndVerify(ctx context.Context, cfg *domain.TenantIDPConfig, code, codeVerifier, redirectURI, nonce string) (*domain.OIDCUserInfo, error) {
	if !c.validOIDCConfig(cfg) {
		return nil, errors.New("tenant OIDC configuration is incomplete")
	}
	doc, err := c.resolveEndpoints(ctx, cfg)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", cfg.ClientID)
	form.Set("code_verifier", codeVerifier)
	if cfg.ClientSecretEnc != "" {
		form.Set("client_secret", cfg.ClientSecretEnc)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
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

	return c.verify(ctx, doc.Issuer, doc.JWKSURI, cfg.ClientID, tokenPayload.IDToken, nonce)
}

func (c *OIDCClient) resolveEndpoints(ctx context.Context, cfg *domain.TenantIDPConfig) (oidcDiscoveryDoc, error) {
	trimmedIssuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	explicitJWKS := strings.TrimSpace(cfg.JWKSUri)
	cacheKey := trimmedIssuer + "|" + explicitJWKS

	if rawEntry, ok := c.discovery.Load(cacheKey); ok {
		entry := rawEntry.(oidcDiscoveryEntry)
		if time.Since(entry.fetchedAt) < discoveryTTL {
			return entry.doc, nil
		}
	}

	discURL := trimmedIssuer + "/.well-known/openid-configuration"
	discCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(discCtx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("build oidc discovery request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var doc oidcDiscoveryDoc
			if decErr := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&doc); decErr != nil {
				return oidcDiscoveryDoc{}, fmt.Errorf("decode oidc discovery: %w", decErr)
			}
			if doc.Issuer == "" || strings.TrimRight(strings.TrimSpace(doc.Issuer), "/") != trimmedIssuer {
				return oidcDiscoveryDoc{}, errors.New("oidc discovery issuer mismatch")
			}
			jwksURI := explicitJWKS
			if jwksURI == "" {
				jwksURI = strings.TrimSpace(doc.JWKSURI)
			}
			if !c.validEndpointURL(doc.AuthorizationEndpoint) || !c.validEndpointURL(doc.TokenEndpoint) || !c.validEndpointURL(jwksURI) {
				return oidcDiscoveryDoc{}, errors.New("oidc discovery returned invalid endpoint URL")
			}
			resolved := oidcDiscoveryDoc{
				Issuer:                doc.Issuer,
				AuthorizationEndpoint: doc.AuthorizationEndpoint,
				TokenEndpoint:         doc.TokenEndpoint,
				JWKSURI:               jwksURI,
			}
			c.discovery.Store(cacheKey, oidcDiscoveryEntry{doc: resolved, fetchedAt: time.Now()})
			return resolved, nil
		}
	}

	// Preserve legacy/offline fixtures that explicitly configure JWKSUri without exposing discovery.
	if explicitJWKS != "" {
		return oidcDiscoveryDoc{
			Issuer:                cfg.IssuerURL,
			AuthorizationEndpoint: trimmedIssuer + "/authorize",
			TokenEndpoint:         trimmedIssuer + "/token",
			JWKSURI:               explicitJWKS,
		}, nil
	}
	return oidcDiscoveryDoc{}, errors.New("oidc discovery failed and jwks_uri is not configured")
}

func (c *OIDCClient) validOIDCConfig(cfg *domain.TenantIDPConfig) bool {
	if cfg == nil || cfg.ClientID == "" || !c.validEndpointURL(cfg.IssuerURL) {
		return false
	}
	if strings.TrimSpace(cfg.JWKSUri) != "" && !c.validEndpointURL(cfg.JWKSUri) {
		return false
	}
	return true
}

func (c *OIDCClient) validEndpointURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return c.allowLoopbackHTTP && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")
}

func (c *OIDCClient) verify(ctx context.Context, issuer, jwksURI, clientID, raw, nonce string) (*domain.OIDCUserInfo, error) {
	keys, ok := c.keys.Load(jwksURI)
	if !ok {
		keyContext := oidc.ClientContext(ctx, c.httpClient)
		keys, _ = c.keys.LoadOrStore(jwksURI, oidc.NewRemoteKeySet(keyContext, jwksURI))
	}
	verifier := oidc.NewVerifier(issuer, keys.(*oidc.RemoteKeySet), &oidc.Config{
		ClientID:             clientID,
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
	if (len(token.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != clientID {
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
