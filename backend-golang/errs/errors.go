package errs

import (
	"errors"
	"net/http"
)

// Sentinel domain errors (transport-agnostic).
var (
	ErrNotFound                = errors.New("resource not found")
	ErrUnauthorized            = errors.New("unauthorized access")
	ErrTokenReuseDetected      = errors.New("refresh token reuse detected")
	ErrForbidden               = errors.New("forbidden access")
	ErrStepUpMFARequired       = errors.New("step-up MFA verification required")
	ErrCoolingOffActive        = errors.New("account is in 24h cooling-off period")
	ErrBadRequest              = errors.New("bad request")
	ErrInternal                = errors.New("internal server error")
	ErrConflict                = errors.New("resource conflict")
	ErrMaxDevicesReached       = errors.New("maximum 4 active devices reached")
	ErrSoDViolation            = errors.New("separation of duties violation")
	ErrRequestAlreadyFinalized = errors.New("access request already finalized")
	ErrUnprocessableEntity     = errors.New("unprocessable entity")
	ErrValidation              = errors.New("validation failed")
	ErrAccountLocked           = errors.New("account temporarily locked due to failed attempts")
	ErrInvalidToken            = errors.New("invalid or expired authentication token")
	ErrSessionRevoked          = errors.New("session has been revoked")
	ErrRateLimited             = errors.New("rate limit exceeded")
	ErrServiceUnavailable      = errors.New("service temporarily unavailable")
)

// Standardized API Contract status & error codes.
const (
	CodeSuccess                 = "OK"
	CodeValidationFailed        = "VALIDATION_ERROR"
	CodeUnauthorized            = "UNAUTHORIZED"
	CodeTokenReuseDetected      = "TOKEN_REUSE_DETECTED"
	CodeForbidden               = "FORBIDDEN"
	CodeStepUpMFARequired       = "STEP_UP_MFA_REQUIRED"
	CodeCoolingOffActive        = "COOLING_OFF_ACTIVE"
	CodeNotFound                = "NOT_FOUND"
	CodeConflict                = "CONFLICT"
	CodeMaxDevicesReached       = "MAX_DEVICES_REACHED"
	CodeSoDViolation            = "SOD_VIOLATION"
	CodeRequestAlreadyFinalized = "REQUEST_ALREADY_FINALIZED"
	CodeUnprocessableEntity     = "UNPROCESSABLE_ENTITY"
	CodeAccountLocked           = "ACCOUNT_LOCKED"
	CodeRateLimited             = "RATE_LIMITED"
	CodeInternalError           = "INTERNAL_ERROR"
	CodeServiceUnavailable      = "SERVICE_UNAVAILABLE"
)

// AppError represents a structured error resolved at the HTTP transport boundary.
type AppError struct {
	StatusCode        int
	Code              string
	Message           string
	Data              any
	Errors            any
	RetryAfterSeconds int
	Err               error
}

func (e *AppError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *AppError) Unwrap() error {
	return e.Err
}

// Resolve maps any domain or wrapped error into an AppError with HTTP status and contract code.
func Resolve(err error) *AppError {
	if err == nil {
		return nil
	}
	var appErr *AppError
	if errors.As(err, &appErr) {
		return appErr
	}

	switch {
	case errors.Is(err, ErrValidation), errors.Is(err, ErrBadRequest):
		return &AppError{StatusCode: http.StatusBadRequest, Code: CodeValidationFailed, Message: err.Error(), Err: err}
	case errors.Is(err, ErrTokenReuseDetected):
		return &AppError{StatusCode: http.StatusUnauthorized, Code: CodeTokenReuseDetected, Message: err.Error(), Err: err}
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrInvalidToken), errors.Is(err, ErrSessionRevoked):
		return &AppError{StatusCode: http.StatusUnauthorized, Code: CodeUnauthorized, Message: err.Error(), Err: err}
	case errors.Is(err, ErrStepUpMFARequired):
		return &AppError{StatusCode: http.StatusForbidden, Code: CodeStepUpMFARequired, Message: err.Error(), Err: err}
	case errors.Is(err, ErrCoolingOffActive):
		return &AppError{StatusCode: http.StatusForbidden, Code: CodeCoolingOffActive, Message: err.Error(), Err: err}
	case errors.Is(err, ErrForbidden):
		return &AppError{StatusCode: http.StatusForbidden, Code: CodeForbidden, Message: err.Error(), Err: err}
	case errors.Is(err, ErrNotFound):
		return &AppError{StatusCode: http.StatusNotFound, Code: CodeNotFound, Message: err.Error(), Err: err}
	case errors.Is(err, ErrMaxDevicesReached):
		return &AppError{StatusCode: http.StatusConflict, Code: CodeMaxDevicesReached, Message: err.Error(), Err: err}
	case errors.Is(err, ErrSoDViolation):
		return &AppError{StatusCode: http.StatusConflict, Code: CodeSoDViolation, Message: err.Error(), Err: err}
	case errors.Is(err, ErrRequestAlreadyFinalized):
		return &AppError{StatusCode: http.StatusConflict, Code: CodeRequestAlreadyFinalized, Message: err.Error(), Err: err}
	case errors.Is(err, ErrConflict):
		return &AppError{StatusCode: http.StatusConflict, Code: CodeConflict, Message: err.Error(), Err: err}
	case errors.Is(err, ErrUnprocessableEntity):
		return &AppError{StatusCode: http.StatusUnprocessableEntity, Code: CodeUnprocessableEntity, Message: err.Error(), Err: err}
	case errors.Is(err, ErrAccountLocked):
		return &AppError{StatusCode: http.StatusLocked, Code: CodeAccountLocked, Message: err.Error(), Err: err}
	case errors.Is(err, ErrRateLimited):
		return &AppError{StatusCode: http.StatusTooManyRequests, Code: CodeRateLimited, Message: err.Error(), RetryAfterSeconds: 60, Err: err}
	case errors.Is(err, ErrServiceUnavailable):
		return &AppError{StatusCode: http.StatusServiceUnavailable, Code: CodeServiceUnavailable, Message: err.Error(), Err: err}
	default:
		return &AppError{StatusCode: http.StatusInternalServerError, Code: CodeInternalError, Message: "internal server error", Err: err}
	}
}
