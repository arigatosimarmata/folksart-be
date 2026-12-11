package usecases

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

type pendingMemberSync struct {
	tenantID     string
	userID       string
	membershipID string
	version      int64
}

// AuthZEpochPublisher propagates committed MySQL Primary epoch bumps to Redis
// monotonically with bounded retries and tracks pending reconciliation keys on failure (ADR-004).
type AuthZEpochPublisher struct {
	sessionStore domain.SessionStore
	authZCache   domain.AuthZCache
	onFallback   func(dependency, reason string)
	retryDelays  []time.Duration

	mu             sync.Mutex
	reconcileDirty bool
	pendingTenant  map[string]int64
	pendingRole    map[string]int64
	pendingMember  map[string]pendingMemberSync
}

func NewAuthZEpochPublisher(
	sessionStore domain.SessionStore,
	authZCache domain.AuthZCache,
	onFallback func(dependency, reason string),
) *AuthZEpochPublisher {
	return &AuthZEpochPublisher{
		sessionStore:  sessionStore,
		authZCache:    authZCache,
		onFallback:    onFallback,
		retryDelays:   []time.Duration{15 * time.Millisecond, 45 * time.Millisecond},
		pendingTenant: make(map[string]int64),
		pendingRole:   make(map[string]int64),
		pendingMember: make(map[string]pendingMemberSync),
	}
}

func (p *AuthZEpochPublisher) WithRetryDelays(delays []time.Duration) *AuthZEpochPublisher {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retryDelays = append([]time.Duration(nil), delays...)
	return p
}

func (p *AuthZEpochPublisher) PublishTenantEpoch(ctx context.Context, tenantID, roleID string, tenantVer, roleVer int64) {
	if p == nil {
		return
	}
	if p.sessionStore != nil && tenantID != "" && tenantVer > 0 {
		err := p.retryOp(ctx, func() error {
			if err := p.sessionStore.SetTenantEpoch(ctx, tenantID, tenantVer); err != nil {
				return err
			}
			if roleID != "" && roleVer > 0 {
				return p.sessionStore.SetRoleEpoch(ctx, roleID, roleVer)
			}
			return nil
		})
		if err != nil {
			p.recordPendingTenant(tenantID, roleID, tenantVer, roleVer)
			p.reportFallback("redis_session_epoch", "tenant_epoch_publish_failed")
		} else {
			p.clearPendingTenant(tenantID, roleID, tenantVer, roleVer)
		}
	}
	p.publishInvalidation(ctx, domain.InvalidationEvent{
		Type:    "role_bump",
		ID:      nonEmpty(roleID, tenantID),
		Version: tenantVer,
	})
}

func (p *AuthZEpochPublisher) PublishMemberEpoch(ctx context.Context, tenantID, userID, membershipID string, memberVer int64) {
	if p == nil {
		return
	}
	if p.sessionStore != nil && tenantID != "" && memberVer > 0 {
		err := p.retryOp(ctx, func() error {
			if userID != "" {
				if err := p.sessionStore.SetMemberEpoch(ctx, tenantID+":"+userID, memberVer); err != nil {
					return err
				}
			}
			if membershipID != "" {
				if err := p.sessionStore.SetMemberEpoch(ctx, membershipID, memberVer); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			p.recordPendingMember(tenantID, userID, membershipID, memberVer)
			p.reportFallback("redis_session_epoch", "member_epoch_publish_failed")
		} else {
			p.clearPendingMember(tenantID, userID, memberVer)
		}
	}
	target := nonEmpty(userID, membershipID)
	p.publishInvalidation(ctx, domain.InvalidationEvent{
		Type:    "member_bump",
		ID:      target,
		Version: memberVer,
	})
}

func (p *AuthZEpochPublisher) HasPendingSync(tenantID, userID string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reconcileDirty {
		return true
	}
	if p.pendingTenant[tenantID] > 0 {
		return true
	}
	if _, ok := p.pendingMember[tenantID+":"+userID]; ok {
		return true
	}
	return false
}

// NeedsReconcile returns true if startup reconciliation failed or runtime epoch publishes are pending.
func (p *AuthZEpochPublisher) NeedsReconcile() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reconcileDirty || len(p.pendingTenant) > 0 || len(p.pendingRole) > 0 || len(p.pendingMember) > 0
}

// ReconcileFromPrimary monotonically synchronizes all tenant and member epochs from MySQL Primary
// into Redis Session Store (surviving API restarts while Redis still holds stale pre-revocation epochs).
func (p *AuthZEpochPublisher) ReconcileFromPrimary(ctx context.Context, authZRepo domain.AuthZRepository) error {
	if p == nil {
		return nil
	}
	if authZRepo == nil || p.sessionStore == nil {
		p.mu.Lock()
		p.reconcileDirty = true
		p.mu.Unlock()
		return errors.New("reconcile authz epochs: repository or session store missing")
	}

	tenants, memberships, err := authZRepo.ListAuthZEpochsPrimary(ctx)
	if err != nil {
		p.mu.Lock()
		p.reconcileDirty = true
		p.mu.Unlock()
		p.reportFallback("mysql_primary", "reconcile_load_epochs_failed")
		return err
	}

	tenantVerMap := make(map[string]int64, len(tenants))
	var syncErr error
	for _, t := range tenants {
		if t.TenantID == "" {
			continue
		}
		if t.TenantVersion > 0 {
			tenantVerMap[t.TenantID] = t.TenantVersion
			if err := p.sessionStore.SetTenantEpoch(ctx, t.TenantID, t.TenantVersion); err != nil {
				syncErr = errors.Join(syncErr, err)
			}
		}
		if t.Status != "active" {
			if err := p.sessionStore.SetTenantRevoked(ctx, t.TenantID, "all", "reconciled_inactive_tenant"); err != nil {
				syncErr = errors.Join(syncErr, err)
			}
		}
	}

	memberVerMap := make(map[string]int64, len(memberships))
	for _, m := range memberships {
		if m.TenantID == "" || m.UserID == "" {
			continue
		}
		key := m.TenantID + ":" + m.UserID
		if m.MemberVersion > 0 {
			memberVerMap[key] = m.MemberVersion
			if err := p.writeMemberEpochs(ctx, pendingMemberSync{
				tenantID:     m.TenantID,
				userID:       m.UserID,
				membershipID: m.MembershipID,
				version:      m.MemberVersion,
			}); err != nil {
				syncErr = errors.Join(syncErr, err)
			}
		}
		if m.Status != "active" && p.authZCache != nil {
			tVer := tenantVerMap[m.TenantID]
			if m.MemberVersion > 0 && tVer > 0 {
				bundleKey := "authz:bundle:" + m.TenantID + ":" + m.UserID + ":" + strconv.FormatInt(m.MemberVersion, 10) + ":" + strconv.FormatInt(tVer, 10)
				_ = p.authZCache.DeleteBundle(ctx, bundleKey)
			}
		}
	}

	p.publishInvalidation(ctx, domain.InvalidationEvent{
		Type:    "reconcile",
		ID:      "all",
		Version: time.Now().UTC().Unix(),
	})

	if syncErr != nil {
		p.mu.Lock()
		p.reconcileDirty = true
		p.mu.Unlock()
		p.reportFallback("redis_session_epoch", "reconcile_from_primary_failed")
		return syncErr
	}

	if err := p.FlushPending(ctx); err != nil {
		p.mu.Lock()
		p.reconcileDirty = true
		p.mu.Unlock()
		p.reportFallback("redis_session_epoch", "reconcile_flush_pending_failed")
		return err
	}

	p.mu.Lock()
	p.reconcileDirty = false
	for tid, pv := range p.pendingTenant {
		if rv, ok := tenantVerMap[tid]; ok && rv >= pv {
			delete(p.pendingTenant, tid)
		}
	}
	for key, pm := range p.pendingMember {
		if rv, ok := memberVerMap[key]; ok && rv >= pm.version {
			delete(p.pendingMember, key)
		}
	}
	p.mu.Unlock()
	return nil
}

func (p *AuthZEpochPublisher) ClearSynced(tenantID, userID string, tenantVer, memberVer int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.pendingTenant[tenantID]; ok && tenantVer >= cur {
		delete(p.pendingTenant, tenantID)
	}
	key := tenantID + ":" + userID
	if cur, ok := p.pendingMember[key]; ok && memberVer >= cur.version {
		delete(p.pendingMember, key)
	}
}

func (p *AuthZEpochPublisher) FlushPending(ctx context.Context) error {
	if p == nil || p.sessionStore == nil {
		return nil
	}
	p.mu.Lock()
	tenants := make(map[string]int64, len(p.pendingTenant))
	for k, v := range p.pendingTenant {
		tenants[k] = v
	}
	roles := make(map[string]int64, len(p.pendingRole))
	for k, v := range p.pendingRole {
		roles[k] = v
	}
	members := make(map[string]pendingMemberSync, len(p.pendingMember))
	for k, v := range p.pendingMember {
		members[k] = v
	}
	p.mu.Unlock()

	var joined error
	for tid, ver := range tenants {
		if err := p.sessionStore.SetTenantEpoch(ctx, tid, ver); err != nil {
			joined = errors.Join(joined, err)
			continue
		}
		p.mu.Lock()
		if cur, ok := p.pendingTenant[tid]; ok && ver >= cur {
			delete(p.pendingTenant, tid)
		}
		p.mu.Unlock()
	}
	for rid, ver := range roles {
		if err := p.sessionStore.SetRoleEpoch(ctx, rid, ver); err != nil {
			joined = errors.Join(joined, err)
			continue
		}
		p.mu.Lock()
		if cur, ok := p.pendingRole[rid]; ok && ver >= cur {
			delete(p.pendingRole, rid)
		}
		p.mu.Unlock()
	}
	for k, m := range members {
		if err := p.writeMemberEpochs(ctx, m); err != nil {
			joined = errors.Join(joined, err)
			continue
		}
		p.mu.Lock()
		if cur, ok := p.pendingMember[k]; ok && m.version >= cur.version {
			delete(p.pendingMember, k)
		}
		p.mu.Unlock()
	}
	return joined
}

func (p *AuthZEpochPublisher) writeMemberEpochs(ctx context.Context, m pendingMemberSync) error {
	if m.userID != "" {
		if err := p.sessionStore.SetMemberEpoch(ctx, m.tenantID+":"+m.userID, m.version); err != nil {
			return err
		}
	}
	if m.membershipID != "" {
		if err := p.sessionStore.SetMemberEpoch(ctx, m.membershipID, m.version); err != nil {
			return err
		}
	}
	return nil
}

func (p *AuthZEpochPublisher) publishInvalidation(ctx context.Context, ev domain.InvalidationEvent) {
	if p.authZCache == nil {
		return
	}
	if err := p.authZCache.PublishInvalidation(ctx, ev); err != nil {
		p.reportFallback("redis_authz_cache", "pubsub_publish_failed")
	}
}

func (p *AuthZEpochPublisher) retryOp(ctx context.Context, fn func() error) error {
	err := fn()
	if err == nil {
		return nil
	}
	p.mu.Lock()
	delays := append([]time.Duration(nil), p.retryDelays...)
	p.mu.Unlock()

	for _, d := range delays {
		if d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if err = fn(); err == nil {
			return nil
		}
	}
	return err
}

func (p *AuthZEpochPublisher) recordPendingTenant(tenantID, roleID string, tenantVer, roleVer int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if tenantVer > p.pendingTenant[tenantID] {
		p.pendingTenant[tenantID] = tenantVer
	}
	if roleID != "" && roleVer > p.pendingRole[roleID] {
		p.pendingRole[roleID] = roleVer
	}
}

func (p *AuthZEpochPublisher) clearPendingTenant(tenantID, roleID string, tenantVer, roleVer int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.pendingTenant[tenantID]; ok && tenantVer >= cur {
		delete(p.pendingTenant, tenantID)
	}
	if roleID != "" {
		if cur, ok := p.pendingRole[roleID]; ok && roleVer >= cur {
			delete(p.pendingRole, roleID)
		}
	}
}

func (p *AuthZEpochPublisher) recordPendingMember(tenantID, userID, membershipID string, memberVer int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := tenantID + ":" + userID
	cur := p.pendingMember[key]
	if memberVer > cur.version {
		p.pendingMember[key] = pendingMemberSync{
			tenantID:     tenantID,
			userID:       userID,
			membershipID: membershipID,
			version:      memberVer,
		}
	}
}

func (p *AuthZEpochPublisher) clearPendingMember(tenantID, userID string, memberVer int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := tenantID + ":" + userID
	if cur, ok := p.pendingMember[key]; ok && memberVer >= cur.version {
		delete(p.pendingMember, key)
	}
}

func (p *AuthZEpochPublisher) reportFallback(dep, reason string) {
	if p.onFallback != nil {
		p.onFallback(dep, reason)
	}
}
