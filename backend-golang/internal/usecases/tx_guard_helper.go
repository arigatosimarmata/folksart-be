package usecases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

func requireStrictAuthActor(ctx context.Context) (ctxutil.ActorContext, error) {
	actor, err := requireAuthActor(ctx)
	if err != nil {
		return ctxutil.ActorContext{}, err
	}
	if actor.IsLimitedToken {
		return ctxutil.ActorContext{}, fmt.Errorf("%w: limited token cannot access this resource", errs.ErrForbidden)
	}
	return actor, nil
}

func runInTx(ctx context.Context, uow domain.UnitOfWork, fn func(txCtx context.Context) error) error {
	if uow != nil {
		return uow.Execute(ctx, fn)
	}
	return fn(ctx)
}

func lockAuthoritativeActorStateInTx(
	txCtx context.Context,
	authZRepo domain.AuthZRepository,
	actor ctxutil.ActorContext,
	targetMemID string,
) (*domain.MemberAuthZState, map[string]struct{}, error) {
	if authZRepo == nil {
		return nil, nil, fmt.Errorf("%w: authoritative authz repository unavailable", errs.ErrServiceUnavailable)
	}
	state, err := authZRepo.LockMemberAuthZStatePrimary(txCtx, actor.TenantID, actor.UserID, false, targetMemID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
		return nil, nil, errs.ErrForbidden
	}
	if (actor.AuthZTenantVersion > 0 && state.TenantVersion < actor.AuthZTenantVersion) ||
		(actor.AuthZMemberVersion > 0 && state.MemberVersion < actor.AuthZMemberVersion) {
		return nil, nil, fmt.Errorf("%w: unconfirmed authz version during mutation", errs.ErrServiceUnavailable)
	}
	return state, toPermSet(state.Permissions), nil
}

func acquireIdempotencyInTx[T any](
	txCtx context.Context,
	idemRepo domain.IdempotencyRepository,
	scope, idemKey, reqHash string,
) (*T, error) {
	if idemRepo == nil || idemKey == "" {
		return nil, nil
	}
	rec, acquired, err := idemRepo.Acquire(txCtx, scope, idemKey, reqHash, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: acquire idempotency lock: %v", errs.ErrServiceUnavailable, err)
	}
	if acquired || rec == nil {
		return nil, nil
	}
	if rec.RequestHash != reqHash {
		return nil, fmt.Errorf("%w: idempotency key reused with different payload", errs.ErrUnprocessableEntity)
	}
	if rec.Status == "COMPLETED" && rec.ResponseBody != "" {
		var cached T
		if uErr := json.Unmarshal([]byte(rec.ResponseBody), &cached); uErr != nil {
			return nil, fmt.Errorf("%w: decode cached idempotency response: %v", errs.ErrInternal, uErr)
		}
		return &cached, nil
	}
	return nil, fmt.Errorf("%w: request with this idempotency key is already in progress", errs.ErrConflict)
}

func completeIdempotencyInTx(
	txCtx context.Context,
	idemRepo domain.IdempotencyRepository,
	scope, idemKey string,
	statusCode int,
	payload any,
) error {
	if idemRepo == nil || idemKey == "" {
		return nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: encode idempotency response: %v", errs.ErrInternal, err)
	}
	if err := idemRepo.Complete(txCtx, scope, idemKey, statusCode, string(raw)); err != nil {
		return fmt.Errorf("%w: complete idempotency record: %v", errs.ErrServiceUnavailable, err)
	}
	return nil
}

func hashCanonicalParts(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func hasAnyPerm(permSet map[string]struct{}, perms ...string) bool {
	if _, wild := permSet["*"]; wild {
		return true
	}
	for _, p := range perms {
		if _, ok := permSet[p]; ok {
			return true
		}
	}
	return false
}
