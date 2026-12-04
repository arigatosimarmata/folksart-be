package domain

import "context"

type OIDCAuthorizationURL struct {
	URL           string `json:"authorizationUrl"`
	State         string `json:"state"`
	CodeChallenge string `json:"-"`
}

type OIDCUserInfo struct {
	Subject       string
	Email         string
	Name          string
	EmailVerified bool
}

type OIDCClient interface {
	BuildAuthorizationURL(cfg *TenantIDPConfig, redirectURI, state, codeChallenge, nonce string) (string, error)
	ExchangeAndVerify(ctx context.Context, cfg *TenantIDPConfig, code, codeVerifier, redirectURI string) (*OIDCUserInfo, error)
}
