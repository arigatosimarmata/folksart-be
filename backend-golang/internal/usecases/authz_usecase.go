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
	epochPub     *AuthZEpochPublisher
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

func (u *AuthZUsecase) WithEpochPublisher(pub *AuthZEpochPublisher) *AuthZUsecase {
	u.epochPub = pub
	return u
}

func (u *AuthZUsecase) CheckPermission(ctx context.Context, req domain.AuthZRequest) (bool, error) {
	if req.Authoritative {
		allowed, _, _, err := u.CheckPermissionAuthoritative(ctx, req)
		return allowed, err
	}
	if req.TenantID == "" || req.UserID == "" || req.Action == "" {
		return false, nil
	}
	if req.OwnerID != "" && strings.HasPrefix(req.Action, "ciam:") && req.OwnerID != req.UserID {
		return false, nil
	}
	if u.sessionStore != nil {
		if _, revoked, err := u.sessionStore.GetTenantRevoked(ctx, req.TenantID); err != nil {
			u.reportFallback("redis_session_store", "tenant_revoked_read_error")
		} else if revoked {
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
	return bundleHasPermission(bundle.Permissions, req.Action), nil
}

// CheckPermissionAuthoritative bypasses distributed cache and reads directly from MySQL Primary,
// failing closed (ErrServiceUnavailable) if authoritative state cannot be confirmed.
func (u *AuthZUsecase) CheckPermissionAuthoritative(ctx context.Context, req domain.AuthZRequest) (bool, int64, int64, error) {
	if req.TenantID == "" || req.UserID == "" || req.Action == "" {
		return false, 0, 0, nil
	}
	if req.OwnerID != "" && strings.HasPrefix(req.Action, "ciam:") && req.OwnerID != req.UserID {
		return false, 0, 0, nil
	}
	if u.authZRepo == nil {
		return false, 0, 0, errs.ErrServiceUnavailable
	}
	bundle, err := u.loadFromPrimaryDirect(ctx, req.TenantID, req.UserID)
	if err != nil {
		return false, 0, 0, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if bundle == nil || bundle.TenantID != req.TenantID {
		return false, 0, 0, nil
	}
	return bundleHasPermission(bundle.Permissions, req.Action), bundle.TenantVersion, bundle.MemberVersion, nil
}

func (u *AuthZUsecase) ResolveScopes(ctx context.Context, tenantID, userID string) ([]string, int64, error) {
	if tenantID == "" || userID == "" {
		return nil, 0, nil
	}
	bundle, err := u.loadBundle(ctx, tenantID, userID)
	if err != nil || bundle == nil {
		return nil, 0, err
	}
	perms := append([]string(nil), bundle.Permissions...)
	if perms == nil {
		perms = []string{}
	}
	return perms, bundle.MemberVersion, nil
}

// ResolveScopesAuthoritative bypasses distributed cache and reads directly from MySQL Primary,
// failing closed (ErrServiceUnavailable) if authoritative state cannot be confirmed.
func (u *AuthZUsecase) ResolveScopesAuthoritative(ctx context.Context, tenantID, userID string) ([]string, int64, error) {
	if tenantID == "" || userID == "" {
		return nil, 0, nil
	}
	if u.authZRepo == nil {
		return nil, 0, errs.ErrServiceUnavailable
	}
	bundle, err := u.loadFromPrimaryDirect(ctx, tenantID, userID)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if bundle == nil {
		return nil, 0, nil
	}
	perms := append([]string(nil), bundle.Permissions...)
	if perms == nil {
		perms = []string{}
	}
	return perms, bundle.MemberVersion, nil
}

func resolveScopesAuthoritative(ctx context.Context, eval domain.AuthZEvaluator, tenantID, userID string) ([]string, int64, error) {
	if eval == nil {
		return nil, 0, errs.ErrServiceUnavailable
	}
	var (
		perms []string
		ver   int64
		err   error
	)
	if authEval, ok := eval.(domain.AuthoritativeAuthZEvaluator); ok {
		perms, ver, err = authEval.ResolveScopesAuthoritative(ctx, tenantID, userID)
	} else {
		perms, ver, err = eval.ResolveScopes(ctx, tenantID, userID)
	}
	if err != nil {
		return nil, 0, err
	}
	if ver > 0 && perms == nil {
		perms = []string{}
	}
	return perms, ver, nil
}

func (u *AuthZUsecase) loadBundle(ctx context.Context, tenantID, userID string) (*domain.AuthZBundle, error) {
	// Primary-on-Miss with singleflight protection (ADR-004, DEG-02, DEG-05).
	if cached, ok := u.tryCacheLookup(ctx, tenantID, userID); ok {
		return cached, nil
	}
	if u.authZRepo == nil {
		return nil, errs.ErrServiceUnavailable
	}

	sfKey := fmt.Sprintf("authz_primary:%s:%s", tenantID, userID)
	v, err, _ := u.sf.Do(sfKey, func() (any, error) {
		return u.loadFromPrimaryDirect(ctx, tenantID, userID)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errs.ErrServiceUnavailable, err)
	}
	if v == nil {
		return nil, nil
	}
	return v.(*domain.AuthZBundle), nil
}

func (u *AuthZUsecase) tryCacheLookup(ctx context.Context, tenantID, userID string) (*domain.AuthZBundle, bool) {
	if u.epochPub != nil && u.epochPub.HasPendingSync(tenantID, userID) {
		u.reportFallback("redis_session_epoch", "pending_epoch_sync")
		return nil, false
	}
	if u.sessionStore == nil || u.authZCache == nil {
		return nil, false
	}
	tVer, mVer, _, err := u.sessionStore.GetEpochVersions(ctx, tenantID, tenantID+":"+userID, nil)
	if err != nil {
		u.reportFallback("redis_session_epoch", "epoch_read_error")
		return nil, false
	}
	if tVer <= 0 || mVer <= 0 {
		u.reportFallback("redis_session_epoch", "epoch_missing")
		return nil, false
	}
	key := fmt.Sprintf("authz:bundle:%s:%s:%d:%d", tenantID, userID, mVer, tVer)
	b, err := u.authZCache.GetBundle(ctx, key)
	if err != nil {
		u.reportFallback("redis_authz_cache", "cache_read_error")
		return nil, false
	}
	if b != nil && b.TenantVersion == tVer && b.MemberVersion == mVer {
		return b, true
	}
	return nil, false
}

func (u *AuthZUsecase) loadFromPrimaryDirect(ctx context.Context, tenantID, userID string) (*domain.AuthZBundle, error) {
	state, err := u.authZRepo.LoadMemberAuthZStatePrimary(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, nil
	}
	if state.TenantStatus != "active" || state.MembershipStatus != "active" {
		u.evictInactiveMemberState(ctx, state)
		return nil, nil
	}

	rolesCopy := append([]string(nil), state.RoleNames...)
	sort.Strings(rolesCopy)
	rHashSum := sha256.Sum256([]byte(strings.Join(rolesCopy, ",")))
	rHash := hex.EncodeToString(rHashSum[:8])

	permsCopy := append([]string(nil), state.Permissions...)
	if permsCopy == nil {
		permsCopy = []string{}
	}

	bundle := &domain.AuthZBundle{
		MembershipID:     state.MembershipID,
		TenantID:         state.TenantID,
		UserID:           state.UserID,
		MemberVersion:    state.MemberVersion,
		TenantVersion:    state.TenantVersion,
		RolesHash:        rHash,
		Roles:            state.RoleNames,
		Permissions:      permsCopy,
		NearestJITExpiry: state.NearestJITExpiry,
		CachedAt:         time.Now().UTC(),
	}

	if u.sessionStore != nil {
		syncOK := true
		if err := u.sessionStore.SetTenantEpoch(ctx, state.TenantID, state.TenantVersion); err != nil {
			syncOK = false
			u.reportFallback("redis_session_epoch", "epoch_write_error")
		}
		if err := u.sessionStore.SetMemberEpoch(ctx, state.TenantID+":"+state.UserID, state.MemberVersion); err != nil {
			syncOK = false
			u.reportFallback("redis_session_epoch", "epoch_write_error")
		}
		if err := u.sessionStore.SetMemberEpoch(ctx, state.MembershipID, state.MemberVersion); err != nil {
			syncOK = false
			u.reportFallback("redis_session_epoch", "epoch_write_error")
		}
		if syncOK && u.epochPub != nil {
			u.epochPub.ClearSynced(state.TenantID, state.UserID, state.TenantVersion, state.MemberVersion)
		}
	}
	if u.authZCache != nil {
		key := fmt.Sprintf("authz:bundle:%s:%s:%d:%d", state.TenantID, state.UserID, state.MemberVersion, state.TenantVersion)
		if err := u.authZCache.SetBundle(ctx, key, *bundle, defaultAuthZBundleTTL); err != nil {
			u.reportFallback("redis_authz_cache", "cache_write_error")
		}
	}
	return bundle, nil
}

func (u *AuthZUsecase) evictInactiveMemberState(ctx context.Context, state *domain.MemberAuthZState) {
	if state == nil {
		return
	}
	if u.sessionStore != nil {
		if state.TenantStatus != "active" && state.TenantID != "" {
			_ = u.sessionStore.SetTenantRevoked(ctx, state.TenantID, "all", "inactive_tenant_primary")
		}
		if state.TenantVersion > 0 && state.TenantID != "" {
			_ = u.sessionStore.SetTenantEpoch(ctx, state.TenantID, state.TenantVersion)
		}
		if state.MemberVersion > 0 && state.TenantID != "" && state.UserID != "" {
			_ = u.sessionStore.SetMemberEpoch(ctx, state.TenantID+":"+state.UserID, state.MemberVersion)
		}
		if state.MemberVersion > 0 && state.MembershipID != "" {
			_ = u.sessionStore.SetMemberEpoch(ctx, state.MembershipID, state.MemberVersion)
		}
	}
	if u.authZCache != nil && state.TenantID != "" && state.UserID != "" && state.MemberVersion > 0 && state.TenantVersion > 0 {
		key := fmt.Sprintf("authz:bundle:%s:%s:%d:%d", state.TenantID, state.UserID, state.MemberVersion, state.TenantVersion)
		_ = u.authZCache.DeleteBundle(ctx, key)
	}
}

func (u *AuthZUsecase) reportFallback(dep, reason string) {
	if u.onFallback != nil {
		u.onFallback(dep, reason)
	}
}

func bundleHasPermission(perms []string, action string) bool {
	for _, p := range perms {
		if p == action || p == "*" {
			return true
		}
	}
	return false
}
