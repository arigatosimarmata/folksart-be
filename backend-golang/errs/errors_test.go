package errs

import (
	"fmt"
	"net/http"
	"testing"
)

func TestResolveStandardErrors(t *testing.T) {
	cases := []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{ErrValidation, http.StatusBadRequest, CodeValidationFailed},
		{fmt.Errorf("bad token: %w", ErrUnauthorized), http.StatusUnauthorized, CodeUnauthorized},
		{ErrTokenReuseDetected, http.StatusUnauthorized, CodeTokenReuseDetected},
		{ErrForbidden, http.StatusForbidden, CodeForbidden},
		{ErrStepUpMFARequired, http.StatusForbidden, CodeStepUpMFARequired},
		{ErrCoolingOffActive, http.StatusForbidden, CodeCoolingOffActive},
		{ErrNotFound, http.StatusNotFound, CodeNotFound},
		{ErrMaxDevicesReached, http.StatusConflict, CodeMaxDevicesReached},
		{ErrSoDViolation, http.StatusConflict, CodeSoDViolation},
		{ErrRequestAlreadyFinalized, http.StatusConflict, CodeRequestAlreadyFinalized},
		{ErrUnprocessableEntity, http.StatusUnprocessableEntity, CodeUnprocessableEntity},
		{ErrAccountLocked, http.StatusLocked, CodeAccountLocked},
		{ErrRateLimited, http.StatusTooManyRequests, CodeRateLimited},
		{ErrServiceUnavailable, http.StatusServiceUnavailable, CodeServiceUnavailable},
	}

	for _, tc := range cases {
		got := Resolve(tc.err)
		if got.StatusCode != tc.wantStatus || got.Code != tc.wantCode {
			t.Fatalf("Resolve(%v) = (%d, %s), want (%d, %s)", tc.err, got.StatusCode, got.Code, tc.wantStatus, tc.wantCode)
		}
	}
}
