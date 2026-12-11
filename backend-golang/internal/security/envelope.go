package security

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// BlindIndex computes a deterministic HMAC-SHA256 index over normalized PII (ADR-007).
func BlindIndex(key []byte, normalizedValue string) string {
	norm := strings.ToLower(strings.TrimSpace(normalizedValue))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(norm))
	return hex.EncodeToString(mac.Sum(nil))
}

// KMSProvider abstracts envelope key management for per-user DEKs and cryptographic erasure.
type KMSProvider interface {
	Ping(ctx context.Context) error
	GenerateWrappedDEK(ctx context.Context) (plaintextDEK []byte, wrappedRef string, err error)
	UnwrapDEK(ctx context.Context, wrappedRef string) (plaintextDEK []byte, err error)
}

// LocalKMS implements AES-256-GCM DEK wrapping using a 32-byte derived master key.
// Used in local/dev/test and as a reference envelope adapter behind KMSProvider.
type LocalKMS struct {
	kek []byte
}

func NewLocalKMS(masterSecret string) (*LocalKMS, error) {
	if strings.TrimSpace(masterSecret) == "" {
		return nil, errors.New("KMS master secret cannot be empty")
	}
	sum := sha256.Sum256([]byte(masterSecret))
	return &LocalKMS{kek: sum[:]}, nil
}

func (k *LocalKMS) Ping(_ context.Context) error {
	if len(k.kek) != 32 {
		return errors.New("kms master key uninitialized")
	}
	return nil
}

func (k *LocalKMS) GenerateWrappedDEK(_ context.Context) ([]byte, string, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, "", fmt.Errorf("generate user DEK: %w", err)
	}
	wrapped, err := encryptAESGCM(k.kek, dek)
	if err != nil {
		return nil, "", fmt.Errorf("wrap user DEK: %w", err)
	}
	return dek, "local-kms:v1:" + wrapped, nil
}

func (k *LocalKMS) UnwrapDEK(_ context.Context, wrappedRef string) ([]byte, error) {
	if wrappedRef == "" || wrappedRef == "ERASED" {
		return nil, errors.New("user DEK has been cryptographically erased")
	}
	const prefix = "local-kms:v1:"
	if !strings.HasPrefix(wrappedRef, prefix) {
		return nil, errors.New("unsupported KMS wrapped DEK reference")
	}
	return decryptAESGCM(k.kek, strings.TrimPrefix(wrappedRef, prefix))
}

func EncryptPII(dek []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return encryptAESGCM(dek, []byte(plaintext))
}

func DecryptPII(dek []byte, ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	pt, err := decryptAESGCM(dek, ciphertext)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// EncryptBytes encrypts arbitrary binary content (such as KYC documents) with AES-256-GCM.
func EncryptBytes(dek, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptBytes decrypts binary content produced by EncryptBytes.
func DecryptBytes(dek, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("ciphertext shorter than nonce")
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func encryptAESGCM(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func decryptAESGCM(key []byte, encoded string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext shorter than nonce")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}
