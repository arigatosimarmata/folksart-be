package domain

import "context"

// TxFunc defines the transaction closure to be executed within a UnitOfWork
type TxFunc func(ctx context.Context) error

// UnitOfWork defines the domain interface for database-agnostic transaction management
type UnitOfWork interface {
	Execute(ctx context.Context, fn TxFunc) error
}
