package domain

import "context"

type OIDCAuthorizationURL struct {
	URL           string `json:"authorizationUrl"`
	State         string `json:"state"`
	Protocol      string `json:"protocol,omitempty"`
	SAMLRequest   string `json:"samlRequest,omitempty"`
	CodeChallenge string `json:"-"`
}

type OIDCUserInfo struct {
	Subject       string
	Email         string
	Name          string
	EmailVerified bool
}

type OIDCClient interface {
	BuildAuthorizationURL(ctx context.Context, cfg *TenantIDPConfig, redirectURI, state, codeChallenge, nonce string) (string, error)
	ExchangeAndVerify(ctx context.Context, cfg *TenantIDPConfig, code, codeVerifier, redirectURI, nonce string) (*OIDCUserInfo, error)
}
