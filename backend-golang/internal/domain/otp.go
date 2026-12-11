package domain

import "context"

// OTPSender delivers OTPs synchronously with Primary -> Backup provider failover.
// Plaintext OTP values must NEVER be persisted to outbox_events or logs.
type OTPSender interface {
	SendOTP(ctx context.Context, channel, destination, code, purpose string) error
}

type ContactAlertSender interface {
	SendContactAlert(ctx context.Context, channel, destination, idempotencyKey string) error
}
