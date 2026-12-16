package clients

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/golang-jwt/jwt/v5"
)

func TestOIDCClientVerifiesIdentityToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	public := key.PublicKey
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "fixture", "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code_verifier") != "verifier" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		claims := jwt.MapClaims{
			"iss": server.URL, "sub": "workforce-1", "aud": "folksart",
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
			"nonce": "request-nonce", "email": "employee@example.com",
			"name": "Example Employee", "email_verified": true,
		}
		switch r.FormValue("code") {
		case "wrong-issuer":
			claims["iss"] = "https://different.example.test"
		case "wrong-audience":
			claims["aud"] = "other-client"
		case "expired":
			claims["exp"] = time.Now().Add(-time.Minute).Unix()
		case "unverified-email":
			claims["email_verified"] = false
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "fixture"
		raw, signErr := token.SignedString(key)
		if signErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.FormValue("code") == "bad-signature" {
			raw += "AA"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": raw})
	})
	config := &domain.TenantIDPConfig{IssuerURL: server.URL, ClientID: "folksart", JWKSUri: server.URL + "/jwks"}
	client := NewOIDCClient(server.Client())
	for _, tc := range []struct{ code, nonce string }{
		{"valid", "request-nonce"}, {"bad-signature", "request-nonce"}, {"wrong-issuer", "request-nonce"},
		{"wrong-audience", "request-nonce"}, {"expired", "request-nonce"}, {"unverified-email", "request-nonce"},
		{"wrong-nonce", "different-nonce"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			identity, err := client.ExchangeAndVerify(t.Context(), config, tc.code, "verifier", "https://app.example.com/cb", tc.nonce)
			if tc.code == "valid" {
				if err != nil || identity == nil || identity.Email != "employee@example.com" {
					t.Fatalf("expected verified identity, got %+v: %v", identity, err)
				}
			} else if err == nil || identity != nil {
				t.Fatalf("expected rejected identity, got %+v: %v", identity, err)
			}
		})
	}
}

func TestOIDCClientDiscoveryGoogleStyleEndpoints(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public := key.PublicKey

	var discoveryHits atomic.Int32
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		discoveryHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/o/oauth2/v2/auth",
			"token_endpoint":         server.URL + "/oauth2/token",
			"jwks_uri":               server.URL + "/oauth2/v3/certs",
		})
	})
	mux.HandleFunc("/oauth2/v3/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "google-k1", "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.FormValue("code_verifier") != "pkce-verifier-1" || r.FormValue("client_secret") != "google-secret-1" || r.FormValue("code") != "auth-code-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		claims := jwt.MapClaims{
			"iss": server.URL, "sub": "google-sub-99", "aud": "google-client-1", "azp": "google-client-1",
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
			"nonce": "nonce-123", "email": "reviewer@gmail.com", "name": "KYC Reviewer", "email_verified": true,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "google-k1"
		raw, signErr := token.SignedString(key)
		if signErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": raw})
	})
	server = httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	cfg := &domain.TenantIDPConfig{
		IssuerURL:       server.URL + "/",
		ClientID:        "google-client-1",
		ClientSecretEnc: "google-secret-1",
		JWKSUri:         "",
	}
	client := NewOIDCClient(server.Client())

	authURL, err := client.BuildAuthorizationURL(t.Context(), cfg, "https://portoari.my.id/sso/cb", "state-1", "challenge-1", "nonce-123")
	if err != nil {
		t.Fatalf("BuildAuthorizationURL failed: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	if parsed.Path != "/o/oauth2/v2/auth" {
		t.Fatalf("expected discovered path /o/oauth2/v2/auth, got %s", parsed.Path)
	}
	q := parsed.Query()
	if q.Get("client_id") != "google-client-1" || q.Get("redirect_uri") != "https://portoari.my.id/sso/cb" ||
		q.Get("state") != "state-1" || q.Get("nonce") != "nonce-123" ||
		q.Get("code_challenge") != "challenge-1" || q.Get("code_challenge_method") != "S256" ||
		q.Get("scope") != "openid profile email" {
		t.Fatalf("unexpected OIDC authorize query params: %v", q)
	}

	info, err := client.ExchangeAndVerify(t.Context(), cfg, "auth-code-1", "pkce-verifier-1", "https://portoari.my.id/sso/cb", "nonce-123")
	if err != nil {
		t.Fatalf("ExchangeAndVerify failed: %v", err)
	}
	if info == nil || info.Subject != "google-sub-99" || info.Email != "reviewer@gmail.com" || info.Name != "KYC Reviewer" || !info.EmailVerified {
		t.Fatalf("unexpected verified OIDCUserInfo: %+v", info)
	}
	if hits := discoveryHits.Load(); hits != 1 {
		t.Fatalf("expected discovery endpoint cached (1 hit), got %d hits", hits)
	}
}

func TestOIDCClientDiscoveryRejectsInvalidDocuments(t *testing.T) {
	t.Run("issuer mismatch fails even with JWKSUri", func(t *testing.T) {
		var server *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://other-issuer.example.com",
				"authorization_endpoint": server.URL + "/auth",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/jwks",
			})
		})
		server = httptest.NewTLSServer(mux)
		t.Cleanup(server.Close)

		client := NewOIDCClient(server.Client())
		cfg := &domain.TenantIDPConfig{IssuerURL: server.URL, ClientID: "cid", JWKSUri: server.URL + "/jwks"}
		_, err := client.BuildAuthorizationURL(t.Context(), cfg, "https://app.example.com/cb", "st", "ch", "nc")
		if err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
			t.Fatalf("expected issuer mismatch error, got %v", err)
		}
	})

	t.Run("non-HTTPS endpoint in discovery fails", func(t *testing.T) {
		var server *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/auth",
				"token_endpoint":         "http://evil.example/token",
				"jwks_uri":               server.URL + "/jwks",
			})
		})
		server = httptest.NewTLSServer(mux)
		t.Cleanup(server.Close)

		client := NewOIDCClient(server.Client())
		cfg := &domain.TenantIDPConfig{IssuerURL: server.URL, ClientID: "cid"}
		_, err := client.BuildAuthorizationURL(t.Context(), cfg, "https://app.example.com/cb", "st", "ch", "nc")
		if err == nil || !strings.Contains(err.Error(), "invalid endpoint URL") {
			t.Fatalf("expected invalid endpoint URL error, got %v", err)
		}
	})

	t.Run("discovery 404 without JWKSUri fails", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		server := httptest.NewTLSServer(mux)
		t.Cleanup(server.Close)

		client := NewOIDCClient(server.Client())
		cfg := &domain.TenantIDPConfig{IssuerURL: server.URL, ClientID: "cid"}
		_, err := client.BuildAuthorizationURL(t.Context(), cfg, "https://app.example.com/cb", "st", "ch", "nc")
		if err == nil || !strings.Contains(err.Error(), "jwks_uri is not configured") {
			t.Fatalf("expected discovery failure when jwks_uri empty, got %v", err)
		}
	})
}
