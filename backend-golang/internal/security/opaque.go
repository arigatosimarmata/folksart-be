package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	PrefixAccessToken        = "fat_v1_"
	PrefixRefreshToken       = "frt_v1_"
	PrefixLimitedRevokeToken = "fat_v1_lim_"
	PrefixServiceSecret      = "fsc_v1_"
)

// OpaqueTokenManager issues CSPRNG >=256-bit versioned opaque tokens and computes
// keyed HMAC-SHA256 digests with dual-pepper rotation support (ADR-002).
type OpaqueTokenManager struct {
	activeVersion string
	activePepper  []byte
	prevPepper    []byte
}

func NewOpaqueTokenManager(version, activePepper, prevPepper string) *OpaqueTokenManager {
	if version == "" {
		version = "v1"
	}
	var prev []byte
	if prevPepper != "" {
		prev = []byte(prevPepper)
	}
	return &OpaqueTokenManager{
		activeVersion: version,
		activePepper:  []byte(activePepper),
		prevPepper:    prev,
	}
}

func (m *OpaqueTokenManager) GenerateAccessToken() (raw, hash string, err error) {
	return m.generateWithPrefix(PrefixAccessToken)
}

func (m *OpaqueTokenManager) GenerateRefreshToken() (raw, hash string, err error) {
	return m.generateWithPrefix(PrefixRefreshToken)
}

func (m *OpaqueTokenManager) GenerateLimitedRevokeToken() (raw, hash string, err error) {
	return m.generateWithPrefix(PrefixLimitedRevokeToken)
}

func (m *OpaqueTokenManager) GenerateServiceSecret() (raw, hash string, err error) {
	return m.generateWithPrefix(PrefixServiceSecret)
}

func (m *OpaqueTokenManager) generateWithPrefix(prefix string) (string, string, error) {
	buf := make([]byte, 32) // 256-bit CSPRNG entropy
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate opaque token entropy: %w", err)
	}
	raw := prefix + base64.RawURLEncoding.EncodeToString(buf)
	return raw, m.HashToken(raw), nil
}

func (m *OpaqueTokenManager) HashToken(raw string) string {
	return hmacSHA256Hex(m.activePepper, raw)
}

// CandidateHashes returns the active pepper digest followed by the previous pepper
// digest (when configured) to allow zero-downtime pepper rotation.
func (m *OpaqueTokenManager) CandidateHashes(raw string) []string {
	if raw == "" {
		return nil
	}
	out := []string{m.HashToken(raw)}
	if len(m.prevPepper) > 0 {
		out = append(out, hmacSHA256Hex(m.prevPepper, raw))
	}
	return out
}

func IsLimitedRevokeToken(raw string) bool {
	return strings.HasPrefix(raw, PrefixLimitedRevokeToken)
}

func IsOpaqueAccessToken(raw string) bool {
	return strings.HasPrefix(raw, PrefixAccessToken)
}

func IsOpaqueRefreshToken(raw string) bool {
	return strings.HasPrefix(raw, PrefixRefreshToken)
}

func hmacSHA256Hex(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}
