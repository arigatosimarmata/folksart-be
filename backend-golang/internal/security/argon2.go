package security

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"folksart-be/backend-golang/errs"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Argon2Params defines calibrated Argon2id cost parameters (ADR-008: 64 MiB, 3 iter, 2 parallel).
type Argon2Params struct {
	MemoryKiB      uint32
	Iterations     uint32
	Parallelism    uint8
	SaltLength     uint32
	KeyLength      uint32
	MaxConcurrency int
}

// DefaultArgon2Params returns the locked ADR-008 production baseline.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB:      65536,
		Iterations:     3,
		Parallelism:    2,
		SaltLength:     16,
		KeyLength:      32,
		MaxConcurrency: 8,
	}
}

// Argon2Hasher hashes and verifies passwords protected by a concurrency semaphore bulkhead
// to prevent CPU/RAM DoS exhaustion during credential-stuffing floods (DEG-07).
type Argon2Hasher struct {
	params   Argon2Params
	sem      chan struct{}
	onReject func()
}

func NewArgon2Hasher(params Argon2Params, onReject func()) *Argon2Hasher {
	if params.MemoryKiB == 0 {
		params.MemoryKiB = 65536
	}
	if params.Iterations == 0 {
		params.Iterations = 3
	}
	if params.Parallelism == 0 {
		params.Parallelism = 2
	}
	if params.SaltLength == 0 {
		params.SaltLength = 16
	}
	if params.KeyLength == 0 {
		params.KeyLength = 32
	}
	if params.MaxConcurrency <= 0 {
		params.MaxConcurrency = 8
	}
	return &Argon2Hasher{
		params:   params,
		sem:      make(chan struct{}, params.MaxConcurrency),
		onReject: onReject,
	}
}

func (h *Argon2Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		if h.onReject != nil {
			h.onReject()
		}
		return fmt.Errorf("%w: password hashing bulkhead saturated", errs.ErrServiceUnavailable)
	}
}

func (h *Argon2Hasher) release() {
	<-h.sem
}

func (h *Argon2Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()

	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2 salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, h.params.KeyLength)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, h.params.MemoryKiB, h.params.Iterations, h.params.Parallelism, b64Salt, b64Hash), nil
}

func (h *Argon2Hasher) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	if encodedHash == "" {
		return false, nil
	}
	if strings.HasPrefix(encodedHash, "$2") {
		if err := h.acquire(ctx); err != nil {
			return false, err
		}
		defer h.release()
		err := bcrypt.CompareHashAndPassword([]byte(encodedHash), []byte(password))
		return err == nil, nil
	}

	mem, iter, par, salt, expected, err := parseArgon2Hash(encodedHash)
	if err != nil {
		return false, err
	}

	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()

	computed := argon2.IDKey([]byte(password), salt, iter, mem, par, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}

func parseArgon2Hash(encoded string) (mem, iter uint32, par uint8, salt, hash []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return 0, 0, 0, nil, nil, errors.New("unsupported argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return 0, 0, 0, nil, nil, errors.New("incompatible argon2id version")
	}

	var mVal, tVal, pVal uint64
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return 0, 0, 0, nil, nil, errors.New("malformed argon2id params")
		}
		v, pErr := strconv.ParseUint(pair[1], 10, 32)
		if pErr != nil {
			return 0, 0, 0, nil, nil, pErr
		}
		switch pair[0] {
		case "m":
			mVal = v
		case "t":
			tVal = v
		case "p":
			pVal = v
		}
	}
	if mVal == 0 || tVal == 0 || pVal == 0 || pVal > 255 {
		return 0, 0, 0, nil, nil, errors.New("invalid argon2id parameter values")
	}

	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("decode argon2 salt: %w", err)
	}
	hash, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("decode argon2 hash: %w", err)
	}

	return uint32(mVal), uint32(tVal), uint8(pVal), salt, hash, nil
}
