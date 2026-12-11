package domain

import (
	"context"
	"time"
)

// SessionCacheRecord is the compact representation stored in Redis Session & Control Store (noeviction).
type SessionCacheRecord struct {
	SessionID        string     `json:"sid"`
	SessionCreatedAt time.Time  `json:"session_created_at"`
	UserID           string     `json:"uid"`
	TenantID         string     `json:"tid"`
	ActorType        string     `json:"actor_type"`
	DeviceID         string     `json:"device_id"`
	DeviceName       string     `json:"device_name,omitempty"`
	DeviceType       string     `json:"device_type,omitempty"`
	FamilyID         string     `json:"family_id"`
	MFAVerifiedAt    *time.Time `json:"mfa_verified_at,omitempty"`
	CoolingOffUntil  *time.Time `json:"cooling_off_until,omitempty"`
	KYCStatus        string     `json:"kyc_status"`
	RiskScore        int        `json:"risk_score"`
	AuthVersion      int64      `json:"auth_ver"`
	Scopes           []string   `json:"scopes"`
	IsLimitedRevoke  bool       `json:"is_limited_revoke,omitempty"`
	ExpiresAt        time.Time  `json:"exp"`
}

// ActiveDeviceSlot describes a customer device entry held in cust:dev:active:{uid}.
type ActiveDeviceSlot struct {
	DeviceID     string    `json:"device_id"`
	SessionID    string    `json:"session_id"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
}

// DeviceReservationResult is returned atomically by reserve_device_slot.lua.
type DeviceReservationResult struct {
	Status        string // "OK_NEW" | "OK_REPLACE" | "ERR_FULL"
	ReservationID string
	OldSessionRef string
	ActiveDevices []ActiveDeviceSlot
}

// RTRGracePayload holds encrypted/opaque response data replayed within the 10s grace window.
type RTRGracePayload struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	SessionID    string `json:"session_id"`
	UserID       string `json:"user_id"`
	TenantID     string `json:"tenant_id"`
}

// RTRRotateResult is returned atomically by rtr_rotate_with_grace.lua.
type RTRRotateResult struct {
	Status      string // "ROTATED" | "GRACE_HIT" | "ERR_REUSE_DETECTED" | "ERR_NOT_FOUND"
	FamilyID    string
	GraceOutput *RTRGracePayload
}

// AuthZBundle is the immutable compiled permission & policy bundle cached in Redis AuthZ Cache (allkeys-lru).
type AuthZBundle struct {
	MembershipID     string     `json:"membership_id"`
	TenantID         string     `json:"tenant_id"`
	UserID           string     `json:"user_id"`
	MemberVersion    int64      `json:"m_ver"`
	TenantVersion    int64      `json:"t_ver"`
	RolesHash        string     `json:"r_hash"`
	Roles            []string   `json:"roles"`
	Permissions      []string   `json:"permissions"`
	NearestJITExpiry *time.Time `json:"nearest_jit_exp,omitempty"`
	CachedAt         time.Time  `json:"cached_at"`
}

// InvalidationEvent is published on iam:pubsub:invalidate to evict L1 caches across API replicas.
type InvalidationEvent struct {
	Type    string `json:"type"` // "tenant_kill" | "member_bump" | "role_bump"
	ID      string `json:"id"`
	Version int64  `json:"version"`
}

// SessionStore abstracts Redis Session & Control Store (noeviction) operations.
type SessionStore interface {
	Ping(ctx context.Context) error

	// Token & Session CRUD
	SaveAccessSession(ctx context.Context, accessHash string, rec SessionCacheRecord, ttl time.Duration) error
	GetAccessSession(ctx context.Context, accessHash string) (*SessionCacheRecord, error)
	MarkSessionMFA(ctx context.Context, sessionID string, verifiedAt time.Time) error
	DeleteAccessSession(ctx context.Context, accessHash string) error
	SaveRefreshSession(ctx context.Context, refreshHash string, rec SessionCacheRecord, ttl time.Duration) error
	RevokeFamily(ctx context.Context, familyID string) error

	// 4-Device Atomic Lua Quota (Customer)
	ReserveDeviceSlot(ctx context.Context, userID, deviceID, rsvID string, now time.Time, rsvTTLSec, maxDevices int) (*DeviceReservationResult, error)
	CommitDeviceSlot(ctx context.Context, userID, deviceID, rsvID, sessionID string, createdAt, now time.Time, maxTTL time.Duration) error
	RollbackDeviceSlot(ctx context.Context, userID, deviceID, rsvID, oldSessionRef string) error
	RemoveDeviceSlot(ctx context.Context, userID, deviceID string) error
	ListActiveDeviceSlots(ctx context.Context, userID string) ([]ActiveDeviceSlot, error)

	// Limited Action Token Daily Counter
	IncrementLimitedRevokeCount(ctx context.Context, userID string, ttl time.Duration) (int64, error)
	GetLimitedRevokeCount(ctx context.Context, userID string) (int64, error)

	// Refresh Token Rotation + Grace Window
	RotateRefreshWithGrace(ctx context.Context, oldRefreshHash, newAccessHash, newRefreshHash, deviceID, attestationHash string,
		newAccessRec, newRefreshRec SessionCacheRecord, graceOut RTRGracePayload, graceTTL, accessTTL, refreshTTL time.Duration) (*RTRRotateResult, error)

	// Tenant Kill-Switch & Monotonic Epoch Versions (noeviction)
	SetTenantRevoked(ctx context.Context, tenantID, scope, reason string) error
	ClearTenantRevoked(ctx context.Context, tenantID string) error
	GetTenantRevoked(ctx context.Context, tenantID string) (string, bool, error)

	GetEpochVersions(ctx context.Context, tenantID, membershipID string, roleIDs []string) (tenantVer, memberVer int64, roleVers map[string]int64, err error)
	SetTenantEpoch(ctx context.Context, tenantID string, version int64) error
	SetMemberEpoch(ctx context.Context, membershipID string, version int64) error
	SetRoleEpoch(ctx context.Context, roleID string, version int64) error

	// OIDC State / PKCE ephemeral store
	SaveOIDCState(ctx context.Context, state, payloadJSON string, ttl time.Duration) error
	ConsumeOIDCState(ctx context.Context, state string) (string, error)
}

// RateLimiter implements Redis noeviction sliding-window rate limiting.
type RateLimiter interface {
	Allow(ctx context.Context, scope, identifier string, limit int, window time.Duration) (allowed bool, retryAfterSec int, err error)
}

// AuthZCache abstracts Redis AuthZ Cache (allkeys-lru) + Pub/Sub invalidation.
type AuthZCache interface {
	Ping(ctx context.Context) error
	GetBundle(ctx context.Context, key string) (*AuthZBundle, error)
	SetBundle(ctx context.Context, key string, bundle AuthZBundle, baseTTL time.Duration) error
	DeleteBundle(ctx context.Context, key string) error
	PublishInvalidation(ctx context.Context, ev InvalidationEvent) error
	SubscribeInvalidations(ctx context.Context, handler func(InvalidationEvent)) error
}
