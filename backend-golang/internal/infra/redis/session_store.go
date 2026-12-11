package redis

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
)

//go:embed lua/reserve_device_slot.lua
var reserveDeviceSlotLua string

//go:embed lua/commit_or_rollback_device_slot.lua
var commitOrRollbackDeviceSlotLua string

//go:embed lua/rtr_rotate_with_grace.lua
var rtrRotateWithGraceLua string

//go:embed lua/sliding_window_ratelimit.lua
var slidingWindowRateLimitLua string

//go:embed lua/set_epoch_monotonic.lua
var setEpochMonotonicLua string

var (
	reserveDeviceScript     = goredis.NewScript(reserveDeviceSlotLua)
	commitOrRollbackScript  = goredis.NewScript(commitOrRollbackDeviceSlotLua)
	rtrRotateScript         = goredis.NewScript(rtrRotateWithGraceLua)
	rateLimitScript         = goredis.NewScript(slidingWindowRateLimitLua)
	setEpochMonotonicScript = goredis.NewScript(setEpochMonotonicLua)
)

const familyKeyTTL = 30 * 24 * time.Hour

// SessionStore implements domain.SessionStore and domain.RateLimiter backed by
// the Redis Session & Control Store (noeviction).
type SessionStore struct {
	client *goredis.Client
}

func NewSessionStore(client *goredis.Client) *SessionStore {
	return &SessionStore{client: client}
}

func (s *SessionStore) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

func accessKey(hash string) string  { return "sess:tok:v1:" + hash }
func refreshKey(hash string) string { return "sess:ref:v1:" + hash }
func graceKey(hash string) string   { return "sess:rtr:grace:" + hash }
func familyKey(id string) string    { return "sess:family:" + id }
func devActiveKey(uid string) string {
	return "cust:dev:active:" + uid
}
func devReserveKey(uid, rsvID string) string {
	return fmt.Sprintf("cust:dev:rsv:%s:%s", uid, rsvID)
}
func limRevokeCountKey(uid string) string { return "cust:limrev:cnt:" + uid }
func tenantRevokedKey(tid string) string  { return "tenant:revoked:" + tid }
func verTenantKey(tid string) string      { return "ver:tenant:" + tid }
func verRoleKey(rid string) string        { return "ver:role:" + rid }
func verMemberKey(mid string) string      { return "ver:member:" + mid }
func oidcStateKey(state string) string    { return "oidc:state:" + state }

func (s *SessionStore) SaveAccessSession(ctx context.Context, accessHash string, rec domain.SessionCacheRecord, ttl time.Duration) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal access session: %w", err)
	}
	ak := accessKey(accessHash)
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, ak, string(raw), ttl)
	if rec.FamilyID != "" {
		fk := familyKey(rec.FamilyID)
		pipe.SAdd(ctx, fk, ak)
		pipe.Expire(ctx, fk, familyKeyTTL)
	}
	_, err = pipe.Exec(ctx)
	return err
}

const stepUpValidity = 5 * time.Minute

func sessionMFAKey(sessionID string) string { return "sess:mfa:" + sessionID }

func (s *SessionStore) MarkSessionMFA(ctx context.Context, sessionID string, verifiedAt time.Time) error {
	return s.client.Set(ctx, sessionMFAKey(sessionID), verifiedAt.UTC().Format(time.RFC3339Nano), stepUpValidity).Err()
}

func (s *SessionStore) GetAccessSession(ctx context.Context, accessHash string) (*domain.SessionCacheRecord, error) {
	val, err := s.client.Get(ctx, accessKey(accessHash)).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec domain.SessionCacheRecord
	if err := json.Unmarshal([]byte(val), &rec); err != nil {
		return nil, fmt.Errorf("unmarshal access session: %w", err)
	}
	if !rec.IsLimitedRevoke && rec.SessionID != "" {
		rawTime, err := s.client.Get(ctx, sessionMFAKey(rec.SessionID)).Result()
		if err != nil && !errors.Is(err, goredis.Nil) {
			return nil, err
		}
		if marked, err := time.Parse(time.RFC3339Nano, rawTime); err == nil &&
			(rec.MFAVerifiedAt == nil || marked.After(*rec.MFAVerifiedAt)) {
			rec.MFAVerifiedAt = &marked
		}
	}
	return &rec, nil
}

func (s *SessionStore) DeleteAccessSession(ctx context.Context, accessHash string) error {
	return s.client.Del(ctx, accessKey(accessHash)).Err()
}

func (s *SessionStore) SaveRefreshSession(ctx context.Context, refreshHash string, rec domain.SessionCacheRecord, ttl time.Duration) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal refresh session: %w", err)
	}
	rk := refreshKey(refreshHash)
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, rk, map[string]any{
		"payload":   string(raw),
		"consumed":  "0",
		"device_id": rec.DeviceID,
		"family_id": rec.FamilyID,
	})
	pipe.Expire(ctx, rk, ttl)
	if rec.FamilyID != "" {
		fk := familyKey(rec.FamilyID)
		pipe.SAdd(ctx, fk, rk)
		pipe.Expire(ctx, fk, familyKeyTTL)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *SessionStore) RevokeFamily(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	fk := familyKey(familyID)
	members, err := s.client.SMembers(ctx, fk).Result()
	if err != nil && !errors.Is(err, goredis.Nil) {
		return err
	}
	keys := append(members, fk)
	return s.client.Del(ctx, keys...).Err()
}

func (s *SessionStore) ReserveDeviceSlot(ctx context.Context, userID, deviceID, rsvID string, now time.Time, rsvTTLSec, maxDevices int) (*domain.DeviceReservationResult, error) {
	res, err := reserveDeviceScript.Run(ctx, s.client,
		[]string{devActiveKey(userID), devReserveKey(userID, rsvID)},
		deviceID, rsvID, now.Unix(), rsvTTLSec, maxDevices,
	).Result()
	if err != nil {
		return nil, err
	}
	arr, ok := res.([]any)
	if !ok || len(arr) == 0 {
		return nil, fmt.Errorf("unexpected lua reserve response: %T", res)
	}
	status := fmt.Sprint(arr[0])
	out := &domain.DeviceReservationResult{
		Status:        status,
		ReservationID: rsvID,
	}
	switch status {
	case "OK_NEW":
		return out, nil
	case "OK_REPLACE":
		if len(arr) > 1 {
			out.OldSessionRef = fmt.Sprint(arr[1])
		}
		return out, nil
	case "ERR_FULL":
		for i := 1; i+1 < len(arr); i += 2 {
			dev := fmt.Sprint(arr[i])
			val := fmt.Sprint(arr[i+1])
			if slot, ok := parseDeviceSlotValue(dev, val); ok {
				out.ActiveDevices = append(out.ActiveDevices, slot)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unknown lua reserve status: %s", status)
	}
}

func (s *SessionStore) CommitDeviceSlot(ctx context.Context, userID, deviceID, rsvID, sessionID string, createdAt, now time.Time, maxTTL time.Duration) error {
	val := fmt.Sprintf("%s|%d|%d", sessionID, createdAt.Unix(), now.Unix())
	res, err := commitOrRollbackScript.Run(ctx, s.client,
		[]string{devActiveKey(userID), devReserveKey(userID, rsvID)},
		"COMMIT", deviceID, rsvID, val, int64(maxTTL.Seconds()),
	).Result()
	if err != nil {
		return err
	}
	if fmt.Sprint(res) != "OK" {
		return fmt.Errorf("commit device slot failed: %v", res)
	}
	return nil
}

func (s *SessionStore) RollbackDeviceSlot(ctx context.Context, userID, deviceID, rsvID, oldSessionRef string) error {
	_, err := commitOrRollbackScript.Run(ctx, s.client,
		[]string{devActiveKey(userID), devReserveKey(userID, rsvID)},
		"ROLLBACK", deviceID, rsvID, oldSessionRef, 0,
	).Result()
	return err
}

func (s *SessionStore) RemoveDeviceSlot(ctx context.Context, userID, deviceID string) error {
	return s.client.HDel(ctx, devActiveKey(userID), deviceID).Err()
}

func (s *SessionStore) ListActiveDeviceSlots(ctx context.Context, userID string) ([]domain.ActiveDeviceSlot, error) {
	m, err := s.client.HGetAll(ctx, devActiveKey(userID)).Result()
	if err != nil {
		return nil, err
	}
	out := make([]domain.ActiveDeviceSlot, 0, len(m))
	for dev, val := range m {
		if slot, ok := parseDeviceSlotValue(dev, val); ok {
			out = append(out, slot)
		}
	}
	return out, nil
}

func parseDeviceSlotValue(deviceID, val string) (domain.ActiveDeviceSlot, bool) {
	if strings.HasPrefix(val, "RESERVE:") {
		return domain.ActiveDeviceSlot{}, false
	}
	parts := strings.Split(val, "|")
	if len(parts) < 3 {
		return domain.ActiveDeviceSlot{}, false
	}
	createdUnix, _ := strconv.ParseInt(parts[1], 10, 64)
	lastUnix, _ := strconv.ParseInt(parts[2], 10, 64)
	return domain.ActiveDeviceSlot{
		DeviceID:     deviceID,
		SessionID:    parts[0],
		CreatedAt:    time.Unix(createdUnix, 0).UTC(),
		LastActiveAt: time.Unix(lastUnix, 0).UTC(),
	}, true
}

func (s *SessionStore) IncrementLimitedRevokeCount(ctx context.Context, userID string, ttl time.Duration) (int64, error) {
	k := limRevokeCountKey(userID)
	pipe := s.client.TxPipeline()
	incr := pipe.Incr(ctx, k)
	pipe.Expire(ctx, k, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return incr.Val(), nil
}

func (s *SessionStore) GetLimitedRevokeCount(ctx context.Context, userID string) (int64, error) {
	v, err := s.client.Get(ctx, limRevokeCountKey(userID)).Int64()
	if errors.Is(err, goredis.Nil) {
		return 0, nil
	}
	return v, err
}

func (s *SessionStore) RotateRefreshWithGrace(
	ctx context.Context,
	oldRefreshHash, newAccessHash, newRefreshHash, deviceID, attestationHash string,
	newAccessRec, newRefreshRec domain.SessionCacheRecord,
	graceOut domain.RTRGracePayload,
	graceTTL, accessTTL, refreshTTL time.Duration,
) (*domain.RTRRotateResult, error) {
	newAccJSON, err := json.Marshal(newAccessRec)
	if err != nil {
		return nil, err
	}
	newRefJSON, err := json.Marshal(newRefreshRec)
	if err != nil {
		return nil, err
	}
	graceJSON, err := json.Marshal(graceOut)
	if err != nil {
		return nil, err
	}

	res, err := rtrRotateScript.Run(ctx, s.client,
		[]string{refreshKey(oldRefreshHash), graceKey(oldRefreshHash), accessKey(newAccessHash), refreshKey(newRefreshHash)},
		deviceID, attestationHash,
		int64(graceTTL.Seconds()), int64(accessTTL.Seconds()), int64(refreshTTL.Seconds()),
		string(newAccJSON), string(newRefJSON), string(graceJSON),
	).Result()
	if err != nil {
		return nil, err
	}
	arr, ok := res.([]any)
	if !ok || len(arr) == 0 {
		return nil, fmt.Errorf("unexpected lua rtr response: %T", res)
	}

	status := fmt.Sprint(arr[0])
	out := &domain.RTRRotateResult{Status: status}
	switch status {
	case "ROTATED":
		if len(arr) > 1 {
			out.FamilyID = fmt.Sprint(arr[1])
		}
		if out.FamilyID != "" {
			fk := familyKey(out.FamilyID)
			pipe := s.client.TxPipeline()
			pipe.SAdd(ctx, fk, accessKey(newAccessHash), refreshKey(newRefreshHash))
			pipe.Expire(ctx, fk, familyKeyTTL)
			_, _ = pipe.Exec(ctx)
		}
		return out, nil
	case "GRACE_HIT":
		if len(arr) > 1 {
			var gp domain.RTRGracePayload
			if err := json.Unmarshal([]byte(fmt.Sprint(arr[1])), &gp); err != nil {
				return nil, fmt.Errorf("unmarshal rtr grace payload: %w", err)
			}
			out.GraceOutput = &gp
		}
		return out, nil
	case "ERR_REUSE_DETECTED":
		if len(arr) > 1 {
			out.FamilyID = fmt.Sprint(arr[1])
		}
		if out.FamilyID != "" {
			_ = s.RevokeFamily(ctx, out.FamilyID)
		}
		return out, nil
	case "ERR_NOT_FOUND":
		return out, nil
	default:
		return nil, fmt.Errorf("unknown lua rtr status: %s", status)
	}
}

func (s *SessionStore) SetTenantRevoked(ctx context.Context, tenantID, scope, reason string) error {
	payload, _ := json.Marshal(map[string]string{
		"scope":      scope,
		"reason":     reason,
		"revoked_at": time.Now().UTC().Format(time.RFC3339),
	})
	return s.client.Set(ctx, tenantRevokedKey(tenantID), string(payload), 0).Err()
}

func (s *SessionStore) ClearTenantRevoked(ctx context.Context, tenantID string) error {
	return s.client.Del(ctx, tenantRevokedKey(tenantID)).Err()
}

func (s *SessionStore) GetTenantRevoked(ctx context.Context, tenantID string) (string, bool, error) {
	val, err := s.client.Get(ctx, tenantRevokedKey(tenantID)).Result()
	if errors.Is(err, goredis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *SessionStore) GetEpochVersions(ctx context.Context, tenantID, membershipID string, roleIDs []string) (int64, int64, map[string]int64, error) {
	pipe := s.client.Pipeline()
	tCmd := pipe.Get(ctx, verTenantKey(tenantID))
	mCmd := pipe.Get(ctx, verMemberKey(membershipID))
	rCmds := make(map[string]*goredis.StringCmd, len(roleIDs))
	for _, rid := range roleIDs {
		rCmds[rid] = pipe.Get(ctx, verRoleKey(rid))
	}
	_, err := pipe.Exec(ctx)
	if err != nil && !errors.Is(err, goredis.Nil) {
		return 0, 0, nil, err
	}

	parseOrZero := func(cmd *goredis.StringCmd) int64 {
		v, err := cmd.Int64()
		if err != nil || v <= 0 {
			return 0
		}
		return v
	}

	roleVers := make(map[string]int64, len(roleIDs))
	for rid, cmd := range rCmds {
		roleVers[rid] = parseOrZero(cmd)
	}
	return parseOrZero(tCmd), parseOrZero(mCmd), roleVers, nil
}

func (s *SessionStore) setEpochMonotonic(ctx context.Context, key string, version int64) error {
	if version <= 0 {
		return fmt.Errorf("epoch version must be positive: %d", version)
	}
	return setEpochMonotonicScript.Run(ctx, s.client, []string{key}, version).Err()
}

func (s *SessionStore) SetTenantEpoch(ctx context.Context, tenantID string, version int64) error {
	return s.setEpochMonotonic(ctx, verTenantKey(tenantID), version)
}

func (s *SessionStore) SetMemberEpoch(ctx context.Context, membershipID string, version int64) error {
	return s.setEpochMonotonic(ctx, verMemberKey(membershipID), version)
}

func (s *SessionStore) SetRoleEpoch(ctx context.Context, roleID string, version int64) error {
	return s.setEpochMonotonic(ctx, verRoleKey(roleID), version)
}

func (s *SessionStore) SaveOIDCState(ctx context.Context, state, payloadJSON string, ttl time.Duration) error {
	return s.client.Set(ctx, oidcStateKey(state), payloadJSON, ttl).Err()
}

func (s *SessionStore) ConsumeOIDCState(ctx context.Context, state string) (string, error) {
	k := oidcStateKey(state)
	val, err := s.client.GetDel(ctx, k).Result()
	if errors.Is(err, goredis.Nil) {
		return "", nil
	}
	return val, err
}

func (s *SessionStore) Allow(ctx context.Context, scope, identifier string, limit int, window time.Duration) (bool, int, error) {
	key := fmt.Sprintf("rl:%s:%s", scope, identifier)
	member := uuid.NewString()
	nowMs := time.Now().UnixMilli()
	res, err := rateLimitScript.Run(ctx, s.client, []string{key}, nowMs, window.Milliseconds(), limit, member).Result()
	if err != nil {
		return false, 0, err
	}
	arr, ok := res.([]any)
	if !ok || len(arr) < 2 {
		return false, 0, fmt.Errorf("unexpected lua ratelimit response: %T", res)
	}
	allowedNum, _ := strconv.ParseInt(fmt.Sprint(arr[0]), 10, 64)
	retryAfter, _ := strconv.Atoi(fmt.Sprint(arr[1]))
	return allowedNum == 1, retryAfter, nil
}
