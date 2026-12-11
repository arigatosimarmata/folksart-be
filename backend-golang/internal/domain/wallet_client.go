package domain

import "context"

// WalletClient defines the legacy outbound port interface for interacting with the ArthaPay wallet service.
type WalletClient interface {
	CreateWallet(ctx context.Context, userID, currency string) error
}

// ArthaPayClient defines the Fase 2 outbound integration contract with ArthaPay.
type ArthaPayClient interface {
	WalletClient
	ProvisionWallet(ctx context.Context, tenantID, userID, idempotencyKey, currency string) (walletRef string, ambiguous bool, err error)
	GetWalletStatus(ctx context.Context, userID string) (exists bool, walletRef string, err error)
	CheckClosureEligibility(ctx context.Context, userID string) (eligible bool, reason string, err error)
}
