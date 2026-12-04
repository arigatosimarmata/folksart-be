package security

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"folksart-be/backend-golang/errs"
	"github.com/golang-jwt/jwt/v5"
)

func TestArgon2idHashVerifyAndBulkhead_DEG07(t *testing.T) {
	var rejected atomic.Int32
	// Small memory for fast unit test execution while exercising real Argon2id + bulkhead.
	h := NewArgon2Hasher(Argon2Params{
		MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32, MaxConcurrency: 1,
	}, func() { rejected.Add(1) })

	ctx := context.Background()
	encoded, err := h.Hash(ctx, "StrongP@ssword99!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC format: %s", encoded)
	}
	ok, err := h.Verify(ctx, "StrongP@ssword99!", encoded)
	if err != nil || !ok {
		t.Fatalf("expected valid argon2id verify, ok=%v err=%v", ok, err)
	}
	ok, err = h.Verify(ctx, "WrongPassword!", encoded)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}

	// Simulate bulkhead saturation (MaxConcurrency = 1)
	h.sem <- struct{}{}
	var wg sync.WaitGroup
	wg.Add(1)
	var satErr error
	go func() {
		defer wg.Done()
		_, satErr = h.Verify(ctx, "StrongP@ssword99!", encoded)
	}()
	wg.Wait()
	<-h.sem

	if !errors.Is(satErr, errs.ErrServiceUnavailable) || rejected.Load() != 1 {
		t.Fatalf("expected ErrServiceUnavailable and reject metric=1, got err=%v rejected=%d", satErr, rejected.Load())
	}
}

func TestOpaqueTokenPepperRotation(t *testing.T) {
	mgrV1 := NewOpaqueTokenManager("v1", "pepper-secret-v1-key", "")
	raw, hashV1, err := mgrV1.GenerateAccessToken()
	if err != nil || !IsOpaqueAccessToken(raw) {
		t.Fatalf("unexpected token: %s err=%v", raw, err)
	}

	mgrV2 := NewOpaqueTokenManager("v2", "pepper-secret-v2-key", "pepper-secret-v1-key")
	candidates := mgrV2.CandidateHashes(raw)
	if len(candidates) != 2 || candidates[1] != hashV1 {
		t.Fatalf("expected prev pepper fallback to match hashV1")
	}

	limRaw, _, err := mgrV2.GenerateLimitedRevokeToken()
	if err != nil || !IsLimitedRevokeToken(limRaw) {
		t.Fatalf("expected fat_v1_lim_ prefix, got %s err=%v", limRaw, err)
	}
}

func TestBlindIndexAndDEKCryptographicErasure(t *testing.T) {
	idx1 := BlindIndex([]byte("blind-key"), "  Alice@FolksArt.id ")
	idx2 := BlindIndex([]byte("blind-key"), "alice@folksart.id")
	if idx1 != idx2 || len(idx1) != 64 {
		t.Fatalf("blind index mismatch: %s vs %s", idx1, idx2)
	}

	kms, err := NewLocalKMS("super-master-secret")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dek, wrappedRef, err := kms.GenerateWrappedDEK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cipherEmail, err := EncryptPII(dek, "alice@folksart.id")
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := kms.UnwrapDEK(ctx, wrappedRef)
	if err != nil {
		t.Fatal(err)
	}
	plainEmail, err := DecryptPII(unwrapped, cipherEmail)
	if err != nil || plainEmail != "alice@folksart.id" {
		t.Fatalf("decrypt mismatch: %q err=%v", plainEmail, err)
	}

	// Cryptographic erasure makes PII permanently unreadable.
	if _, err := kms.UnwrapDEK(ctx, "ERASED"); err == nil {
		t.Fatal("expected ERASED DEK unwrap to fail")
	}
}

func TestTOTPRFC6238AndAntiReplay(t *testing.T) {
	secret, uri, err := GenerateTOTPSecret("FolksArt", "alice@folksart.id")
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("unexpected TOTP secret/uri: %s %v", uri, err)
	}
	now := time.Unix(1796400000, 0).UTC()
	step := now.Unix() / totpPeriodSeconds
	code, err := ComputeTOTPCode(secret, step)
	if err != nil {
		t.Fatal(err)
	}

	matchedStep, ok := VerifyTOTPCode(secret, code, now, 0)
	if !ok || matchedStep != step {
		t.Fatalf("expected valid TOTP verification, ok=%v step=%d", ok, matchedStep)
	}
	// Replaying the same step must be rejected.
	if _, ok := VerifyTOTPCode(secret, code, now, matchedStep); ok {
		t.Fatal("expected replayed TOTP code to be rejected")
	}
}

func TestPhantomJWTSignVerifyAndJWKS(t *testing.T) {
	mgr, err := NewPhantomJWTManager("kid-1", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := mgr.Sign(PhantomClaims{
		TenantID:    "t-1",
		ActorType:   "customer",
		AuthVersion: 3,
		DeviceID:    "dev-1",
		KYCStatus:   "Verified",
		RiskScore:   10,
		Scopes:      []string{"ciam:profile:read"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "usr-1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := mgr.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "usr-1" || claims.TenantID != "t-1" || claims.AuthVersion != 3 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	jwks := mgr.JWKS()
	keys := jwks["keys"].([]map[string]any)
	if len(keys) != 1 || keys[0]["alg"] != "EdDSA" || keys[0]["kid"] != "kid-1" {
		t.Fatalf("unexpected JWKS: %+v", jwks)
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := ValidatePasswordPolicy("Password123!"); err == nil {
		t.Fatal("expected breached password to be rejected")
	}
	if err := ValidatePasswordPolicy("short1!"); err == nil {
		t.Fatal("expected short password to be rejected")
	}
	if err := ValidatePasswordPolicy("Str0ng!FolksArt2026"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}
