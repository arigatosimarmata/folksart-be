package usecases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"golang.org/x/sync/singleflight"
)

const defaultAuthZBundleTTL = 5 * time.Minute

type AuthZUsecase struct {
	authZRepo    domain.AuthZRepository
	sessionStore domain.SessionStore
	authZCache   domain.AuthZCache
	onFallback   func(dependency, reason string)
	sf           singleflight.Group
}

func NewAuthZUsecase(
	authZRepo domain.AuthZRepository,
	sessionStore domain.SessionStore,
	authZCache domain.AuthZCache,
	onFallback func(dependency, reason string),
) *AuthZUsecase {
	return &AuthZUsecase{
		authZRepo:    authZRepo,
		sessionStore: sessionStore,
		authZCache:   authZCache,
		onFallback:   onFallback,
	}
}

func (u *AuthZUsecase) CheckPermission(ctx context.Context, req domain.AuthZRequest) (bool, error) {
	if req.TenantID == "" || req.UserID == "" || req.Action == "" {
		return false, nil
	}
	if req.OwnerID != "" && strings.HasPrefix(req.Action, "ciam:") && req.OwnerID != req.UserID {
		return false, nil
	}
	if u.sessionStore != nil {
		if _, revoked, err := u.sessionStore.GetTenantRevoked(ctx, req.TenantID); err == nil && revoked {
			return false, nil
		}
	}

	bundle, err := u.loadBundle(ctx, req.TenantID, req.UserID)
	if err != nil {
		return false, err
	}
	if bundle == nil || bundle.TenantID != req.TenantID {
		return false, nil
	}

	for _, p := range bundle.Permissions {
		if p == req.Action || p == "*" {
			return true, nil
		}
	}
	return false, nil
}

func (u *AuthZUsecase) ResolveScopes(ctx context.Context, tenantID, userID string) ([]string, int64, error) {
	bundle, err := u.loadBundle(ctx, tenantID, userID)
	if err != nil || bundle == nil {
		return nil, 1, err
	}
	return bundle.Permissions, bundle.MemberVersion, nil
}

func (u *AuthZUsecase) loadBundle(ctx context.Context, tenantID, userID string) (*domain.AuthZBundle, error) {
	// Primary-on-Miss with singleflight protection (ADR-004, DEG-02, DEG-05).
	cacheLookup := func() (*domain.AuthZBundle, bool) {
		if u.sessionStore == nil || u.authZCache == nil {
			return nil, false
		}
		tVer, mVer, _, err := u.sessionStore.GetEpochVersions(ctx, tenantID, tenantID+":"+userID, nil)
		if err != nil {
			return nil, false
		}
		key := fmt.Sprintf("authz:bundle:%s:%s:%d:%d", tenantID, userID, mVer, tVer)
		b, err := u.authZCache.GetBundle(ctx, key)
		if err != nil {
			if u.onFallback != nil {
				u.onFallback("redis_authz_cache", "cache_read_error")
			}
			return nil, false
		}
		if b != nil {
			return b, true
		}
		return nil, false
	}

	if cached, ok := cacheLookup(); ok {
		return cached, nil
	}

	sfKey := fmt.Sprintf("authz_primary:%s:%s", tenantID, userID)
	v, err, _ := u.sf.Do(sfKey, func() (any, error) {
		state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, tenantID, userID)
		if err != nil {
			return nil, err
		}
		if state == nil || state.TenantStatus != "active" || state.MembershipStatus != "active" {
			return (*domain.AuthZBundle)(nil), nil
		}

		rolesCopy := append([]string(nil), state.RoleNames...)
		sort.Strings(rolesCopy)
		rHashSum := sha256.Sum256([]byte(strings.Join(rolesCopy, ",")))
		rHash := hex.EncodeToString(rHashSum[:8])

		bundle := &domain.AuthZBundle{
			MembershipID:     state.MembershipID,
			TenantID:         state.TenantID,
			UserID:           state.UserID,
			MemberVersion:    state.MemberVersion,
			TenantVersion:    state.TenantVersion,
			RolesHash:        rHash,
			Roles:            state.RoleNames,
			Permissions:      state.Permissions,
			NearestJITExpiry: state.NearestJITExpiry,
			CachedAt:         time.Now().UTC(),
		}

		if u.sessionStore != nil {
			_ = u.sessionStore.SetTenantEpoch(ctx, state.TenantID, state.TenantVersion)
			_ = u.sessionStore.SetMemberEpoch(ctx, state.TenantID+":"+state.UserID, state.MemberVersion)
			_ = u.sessionStore.SetMemberEpoch(ctx, state.MembershipID, state.MemberVersion)
		}
		if u.authZCache != nil {
			key := fmt.Sprintf("authz:bundle:%s:%s:%d:%d", state.TenantID, state.UserID, state.MemberVersion, state.TenantVersion)
			if err := u.authZCache.SetBundle(ctx, key, *bundle, defaultAuthZBundleTTL); err != nil && u.onFallback != nil {
				u.onFallback("redis_authz_cache", "cache_write_error")
			}
		}
		return bundle, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if v == nil {
		return nil, nil
	}
	return v.(*domain.AuthZBundle), nil
}
