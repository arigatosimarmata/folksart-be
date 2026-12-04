package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const PhantomTokenTTL = 60 * time.Second

// PhantomClaims carries the RFC 7662 extended introspection claims signed for downstream services (ADR-005).
type PhantomClaims struct {
	TenantID        string   `json:"tid"`
	ActorType       string   `json:"actor_type"`
	AuthVersion     int64    `json:"auth_ver"`
	DeviceID        string   `json:"device_id,omitempty"`
	MFAVerifiedAt   string   `json:"mfa_verified_at,omitempty"`
	CoolingOffUntil string   `json:"cooling_off_until,omitempty"`
	KYCStatus       string   `json:"kyc_status"`
	RiskScore       int      `json:"risk_score"`
	Scopes          []string `json:"scopes"`
	jwt.RegisteredClaims
}

// PhantomJWTManager signs and verifies 60s EdDSA internal Phantom Tokens and exposes JWKS.
type PhantomJWTManager struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func NewPhantomJWTManager(kid, privateKeyHex string) (*PhantomJWTManager, error) {
	if kid == "" {
		kid = "phantom-ed25519-v1"
	}
	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey

	if privateKeyHex != "" {
		raw, err := hex.DecodeString(privateKeyHex)
		if err != nil {
			return nil, fmt.Errorf("decode phantom Ed25519 private key hex: %w", err)
		}
		switch len(raw) {
		case ed25519.SeedSize:
			priv = ed25519.NewKeyFromSeed(raw)
		case ed25519.PrivateKeySize:
			priv = ed25519.PrivateKey(raw)
		default:
			return nil, fmt.Errorf("invalid Ed25519 key length %d", len(raw))
		}
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate phantom Ed25519 keypair: %w", err)
		}
	}

	return &PhantomJWTManager{kid: kid, priv: priv, pub: pub}, nil
}

func (m *PhantomJWTManager) Sign(claims PhantomClaims) (string, error) {
	now := time.Now().UTC()
	claims.IssuedAt = jwt.NewNumericDate(now)
	claims.ExpiresAt = jwt.NewNumericDate(now.Add(PhantomTokenTTL))
	if claims.ID == "" {
		claims.ID = uuid.NewString()
	}
	if claims.Issuer == "" {
		claims.Issuer = "folksart-iam"
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, &claims)
	tok.Header["kid"] = m.kid
	return tok.SignedString(m.priv)
}

func (m *PhantomJWTManager) Verify(tokenString string) (*PhantomClaims, error) {
	tok, err := jwt.ParseWithClaims(tokenString, &PhantomClaims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, errors.New("unexpected Phantom JWT signing method")
		}
		return m.pub, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*PhantomClaims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid Phantom JWT claims")
	}
	return claims, nil
}

func (m *PhantomJWTManager) JWKS() map[string]any {
	return map[string]any{
		"keys": []map[string]any{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"use": "sig",
				"alg": "EdDSA",
				"kid": m.kid,
				"x":   base64.RawURLEncoding.EncodeToString(m.pub),
			},
		},
	}
}
