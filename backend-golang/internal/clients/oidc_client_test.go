package clients

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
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
