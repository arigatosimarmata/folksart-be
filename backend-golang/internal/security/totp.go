package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriodSeconds = 30

// GenerateTOTPSecret generates a 160-bit Base32 TOTP secret and otpauth:// URI (RFC 6238).
func GenerateTOTPSecret(issuer, account string) (secretBase32, otpauthURI string, err error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	secretBase32 = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	label := url.PathEscape(fmt.Sprintf("%s:%s", issuer, account))
	q := url.Values{}
	q.Set("secret", secretBase32)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	otpauthURI = fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
	return secretBase32, otpauthURI, nil
}

// ComputeTOTPCode returns the 6-digit RFC 6238 code for a given time step.
func ComputeTOTPCode(secretBase32 string, step int64) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("decode TOTP base32 secret: %w", err)
	}

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)

	return fmt.Sprintf("%06d", codeInt%1000000), nil
}

// VerifyTOTPCode validates a 6-digit TOTP code within +/-1 time step while blocking replay
// of any step <= lastStep.
func VerifyTOTPCode(secretBase32, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	curStep := now.UTC().Unix() / totpPeriodSeconds
	for delta := int64(-1); delta <= 1; delta++ {
		step := curStep + delta
		if step <= lastStep {
			continue
		}
		expected, err := ComputeTOTPCode(secretBase32, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}
