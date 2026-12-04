package security

import (
	"fmt"
	"strings"
	"unicode"

	"folksart-be/backend-golang/errs"
)

var commonBreachedPasswords = map[string]struct{}{
	"password":      {},
	"password123":   {},
	"password123!":  {},
	"p@ssw0rd123!":  {},
	"12345678":      {},
	"1234567890":    {},
	"qwerty123":     {},
	"admin123":      {},
	"letmein123":    {},
	"folksart123":   {},
	"welcome123":    {},
	"p@ssw0rd":      {},
	"p@ssword123":   {},
	"changeme123":   {},
	"iloveyou123":   {},
	"1111111111":    {},
}

// ValidatePasswordPolicy enforces minimum complexity and rejects known breached passwords.
func ValidatePasswordPolicy(password string) error {
	if len(password) < 10 || len(password) > 128 {
		return fmt.Errorf("%w: password must be between 10 and 128 characters", errs.ErrValidation)
	}
	if _, breached := commonBreachedPasswords[strings.ToLower(strings.TrimSpace(password))]; breached {
		return fmt.Errorf("%w: password appears in known breach corpus", errs.ErrValidation)
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSpecial = true
		}
	}
	if !hasUpper || !hasLower || !hasDigit || !hasSpecial {
		return fmt.Errorf("%w: password must contain uppercase, lowercase, digit, and special character", errs.ErrValidation)
	}
	return nil
}
