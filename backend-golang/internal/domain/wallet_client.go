package domain

import "context"

// WalletClient defines the outbound port interface for interacting with the ArthaPay wallet service.
type WalletClient interface {
	CreateWallet(ctx context.Context, userID, currency string) error
}
