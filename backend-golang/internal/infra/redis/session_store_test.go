package redis

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func newTestStore(t *testing.T) (*SessionStore, *AuthZCache, *miniredis.Miniredis, *miniredis.Miniredis) {
	t.Helper()
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() {
		_ = sessCli.Close()
		_ = authzCli.Close()
	})
	return NewSessionStore(sessCli), NewAuthZCache(authzCli), mrSess, mrAuthZ
}

// CON-01: 3 active devices; concurrent login for #4 and #5 allows exactly 1 OK_NEW and 1 ERR_FULL.
func TestReserveDeviceSlot_CON01_ConcurrentFourthAndFifth(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for i := 1; i <= 3; i++ {
		dev := fmt.Sprintf("dev-%d", i)
		rsv := fmt.Sprintf("rsv-%d", i)
		res, err := store.ReserveDeviceSlot(ctx, "usr-1", dev, rsv, now, 30, 4)
		if err != nil || res.Status != "OK_NEW" {
			t.Fatalf("seed device %d failed: res=%+v err=%v", i, res, err)
		}
		if err := store.CommitDeviceSlot(ctx, "usr-1", dev, rsv, fmt.Sprintf("sess-%d", i), now, now, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	results := make([]*domain.DeviceReservationResult, 2)
	errs := make([]error, 2)

	for idx, dev := range []string{"dev-4", "dev-5"} {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			results[i], errs[i] = store.ReserveDeviceSlot(ctx, "usr-1", d, "rsv-"+d, now, 30, 4)
		}(idx, dev)
	}
	wg.Wait()

	okCount, fullCount := 0, 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("unexpected error: %v", errs[i])
		}
		switch results[i].Status {
		case "OK_NEW":
			okCount++
		case "ERR_FULL":
			fullCount++
			if len(results[i].ActiveDevices) != 3 && len(results[i].ActiveDevices) != 4 {
				// Note: active slot #4 may still be RESERVE:* so parsed committed slots = 3 or 4
				t.Fatalf("unexpected active devices length: %d", len(results[i].ActiveDevices))
			}
		default:
			t.Fatalf("unexpected status %s", results[i].Status)
		}
	}
	if okCount != 1 || fullCount != 1 {
		t.Fatalf("expected 1 OK_NEW and 1 ERR_FULL, got ok=%d full=%d", okCount, fullCount)
	}
}

// CON-02: Same device_id returns OK_REPLACE and does not consume an extra slot.
func TestReserveDeviceSlot_CON02_SameDeviceReplace(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for i := 1; i <= 4; i++ {
		dev := fmt.Sprintf("dev-%d", i)
		rsv := fmt.Sprintf("rsv-%d", i)
		res, err := store.ReserveDeviceSlot(ctx, "usr-2", dev, rsv, now, 30, 4)
		if err != nil || res.Status != "OK_NEW" {
			t.Fatalf("seed device %d: %+v %v", i, res, err)
		}
		if err := store.CommitDeviceSlot(ctx, "usr-2", dev, rsv, fmt.Sprintf("sess-%d", i), now, now, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	res, err := store.ReserveDeviceSlot(ctx, "usr-2", "dev-2", "rsv-relogin", now, 30, 4)
	if err != nil || res.Status != "OK_REPLACE" || res.OldSessionRef == "" {
		t.Fatalf("expected OK_REPLACE with old ref, got %+v err=%v", res, err)
	}
	if err := store.CommitDeviceSlot(ctx, "usr-2", "dev-2", "rsv-relogin", "sess-new", now, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}

	slots, err := store.ListActiveDeviceSlots(ctx, "usr-2")
	if err != nil || len(slots) != 4 {
		t.Fatalf("expected 4 slots after replace, got %d err=%v", len(slots), err)
	}
}

// CON-03 & CON-04: RTR grace window returns GRACE_HIT on identical device+attestation; reuse outside grace revokes family.
func TestRTRRotateWithGrace_CON03_CON04(t *testing.T) {
	store, _, mrSess, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	oldRefRec := domain.SessionCacheRecord{
		SessionID: "sess-1", SessionCreatedAt: now, UserID: "usr-1", TenantID: "t-1",
		ActorType: "customer", DeviceID: "dev-1", FamilyID: "fam-1",
	}
	if err := store.SaveRefreshSession(ctx, "old-ref-hash", oldRefRec, time.Hour); err != nil {
		t.Fatal(err)
	}

	newAccRec := oldRefRec
	newRefRec := oldRefRec
	graceOut := domain.RTRGracePayload{
		AccessToken: "fat_v1_next", RefreshToken: "frt_v1_next", ExpiresIn: 900,
		SessionID: "sess-1", UserID: "usr-1", TenantID: "t-1",
	}

	res1, err := store.RotateRefreshWithGrace(ctx, "old-ref-hash", "new-acc-hash", "new-ref-hash",
		"dev-1", "att-1", newAccRec, newRefRec, graceOut, 10*time.Second, 15*time.Minute, 7*24*time.Hour)
	if err != nil || res1.Status != "ROTATED" {
		t.Fatalf("first rotate failed: %+v err=%v", res1, err)
	}

	// Retry within grace window with identical device & attestation -> GRACE_HIT
	res2, err := store.RotateRefreshWithGrace(ctx, "old-ref-hash", "other-acc", "other-ref",
		"dev-1", "att-1", newAccRec, newRefRec, graceOut, 10*time.Second, 15*time.Minute, 7*24*time.Hour)
	if err != nil || res2.Status != "GRACE_HIT" || res2.GraceOutput == nil || res2.GraceOutput.AccessToken != "fat_v1_next" {
		t.Fatalf("expected GRACE_HIT with replayed token, got %+v err=%v", res2, err)
	}

	// Reuse from different device -> ERR_REUSE_DETECTED & family revoked
	res3, err := store.RotateRefreshWithGrace(ctx, "old-ref-hash", "evil-acc", "evil-ref",
		"dev-attacker", "att-1", newAccRec, newRefRec, graceOut, 10*time.Second, 15*time.Minute, 7*24*time.Hour)
	if err != nil || res3.Status != "ERR_REUSE_DETECTED" || res3.FamilyID != "fam-1" {
		t.Fatalf("expected ERR_REUSE_DETECTED for fam-1, got %+v err=%v", res3, err)
	}
	if acc, _ := store.GetAccessSession(ctx, "new-acc-hash"); acc != nil {
		t.Fatal("expected new access session in family to be revoked after reuse detection")
	}

	// Also verify grace expiration triggers reuse on same device
	if err := store.SaveRefreshSession(ctx, "old-ref-2", oldRefRec, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, _ = store.RotateRefreshWithGrace(ctx, "old-ref-2", "new-acc-2", "new-ref-2",
		"dev-1", "att-1", newAccRec, newRefRec, graceOut, 5*time.Second, 15*time.Minute, 7*24*time.Hour)
	mrSess.FastForward(11 * time.Second)
	resExpired, err := store.RotateRefreshWithGrace(ctx, "old-ref-2", "late-acc", "late-ref",
		"dev-1", "att-1", newAccRec, newRefRec, graceOut, 5*time.Second, 15*time.Minute, 7*24*time.Hour)
	if err != nil || resExpired.Status != "ERR_REUSE_DETECTED" {
		t.Fatalf("expected ERR_REUSE_DETECTED after grace window expiry, got %+v err=%v", resExpired, err)
	}
}

// DEG-06: Flushing AuthZ Cache (allkeys-lru) never evicts epochs or rate limits in Session Store (noeviction).
func TestTwoClusterIsolation_DEG06(t *testing.T) {
	store, authz, _, mrAuthZ := newTestStore(t)
	ctx := context.Background()

	if err := store.SetTenantEpoch(ctx, "t-1", 42); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMemberEpoch(ctx, "m-1", 9); err != nil {
		t.Fatal(err)
	}
	if allowed, _, err := store.Allow(ctx, "login", "1.2.3.4", 5, time.Minute); err != nil || !allowed {
		t.Fatalf("rate limit failed: allowed=%v err=%v", allowed, err)
	}

	jitExp := time.Now().UTC().Add(30 * time.Second)
	if err := authz.SetBundle(ctx, "authz:bundle:m-1:9:42:h", domain.AuthZBundle{
		MembershipID: "m-1", TenantID: "t-1", NearestJITExpiry: &jitExp,
	}, 5*time.Minute); err != nil {
		t.Fatal(err)
	}

	// Simulate mass eviction on AuthZ Cache
	mrAuthZ.FlushAll()
	authz.ClearL1()

	if got, _ := authz.GetBundle(ctx, "authz:bundle:m-1:9:42:h"); got != nil {
		t.Fatal("expected bundle to be evicted after FlushAll")
	}
	tVer, mVer, _, err := store.GetEpochVersions(ctx, "t-1", "m-1", nil)
	if err != nil || tVer != 42 || mVer != 9 {
		t.Fatalf("epoch versions corrupted after AuthZ flush: t=%d m=%d err=%v", tVer, mVer, err)
	}
}

func TestMonotonicEpochWritesAndMissingReturnsZero(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	ctx := context.Background()

	tVer, mVer, rVers, err := store.GetEpochVersions(ctx, "t-miss", "m-miss", []string{"r-miss"})
	if err != nil || tVer != 0 || mVer != 0 || rVers["r-miss"] != 0 {
		t.Fatalf("expected 0 for missing epoch keys, got t=%d m=%d r=%d err=%v", tVer, mVer, rVers["r-miss"], err)
	}

	if err := store.SetTenantEpoch(ctx, "t-mono", 5); err != nil {
		t.Fatalf("SetTenantEpoch(5) failed: %v", err)
	}
	if err := store.SetTenantEpoch(ctx, "t-mono", 3); err != nil {
		t.Fatalf("SetTenantEpoch(3) unexpected error: %v", err)
	}
	if err := store.SetMemberEpoch(ctx, "m-mono", 7); err != nil {
		t.Fatalf("SetMemberEpoch(7) failed: %v", err)
	}
	if err := store.SetMemberEpoch(ctx, "m-mono", 4); err != nil {
		t.Fatalf("SetMemberEpoch(4) unexpected error: %v", err)
	}
	if err := store.SetRoleEpoch(ctx, "r-mono", 2); err != nil {
		t.Fatalf("SetRoleEpoch(2) failed: %v", err)
	}
	if err := store.SetRoleEpoch(ctx, "r-mono", 1); err != nil {
		t.Fatalf("SetRoleEpoch(1) unexpected error: %v", err)
	}

	tVer, mVer, rVers, err = store.GetEpochVersions(ctx, "t-mono", "m-mono", []string{"r-mono"})
	if err != nil || tVer != 5 || mVer != 7 || rVers["r-mono"] != 2 {
		t.Fatalf("expected monotonic epochs t=5 m=7 r=2, got t=%d m=%d r=%d err=%v", tVer, mVer, rVers["r-mono"], err)
	}

	if err := store.SetTenantEpoch(ctx, "t-mono", 6); err != nil {
		t.Fatalf("SetTenantEpoch(6) failed: %v", err)
	}
	tVer, _, _, err = store.GetEpochVersions(ctx, "t-mono", "m-mono", nil)
	if err != nil || tVer != 6 {
		t.Fatalf("expected tenant epoch advance to 6, got t=%d err=%v", tVer, err)
	}
	if err := store.SetTenantEpoch(ctx, "t-mono", 0); err == nil {
		t.Fatal("expected error writing non-positive epoch version")
	}
}

func TestStepUpMFAIsSessionScopedAndExpires(t *testing.T) {
	store, _, redis, _ := newTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	save := func(id, hash string, limited bool) {
		t.Helper()
		err := store.SaveAccessSession(ctx, hash, domain.SessionCacheRecord{
			UserID: "same-user", SessionID: id, IsLimitedRevoke: limited, ExpiresAt: now.Add(time.Hour),
		}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	}
	save("session-1", "first", false)
	save("session-2", "other", false)
	save("session-1", "limited", true)
	if err := store.MarkSessionMFA(ctx, "session-1", now); err != nil {
		t.Fatal(err)
	}
	// Rotating an access token for the same session preserves its existing step-up.
	save("session-1", "rotated", false)
	for _, key := range []string{"first", "rotated", "other", "limited"} {
		rec, err := store.GetAccessSession(ctx, key)
		if err != nil || rec == nil {
			t.Fatalf("%s: missing record: %v", key, err)
		}
		if key == "first" || key == "rotated" {
			if rec.MFAVerifiedAt == nil || !rec.MFAVerifiedAt.Equal(now) {
				t.Errorf("%s: expected step-up time", key)
			}
		} else if rec.MFAVerifiedAt != nil {
			t.Errorf("%s: step-up leaked to another token", key)
		}
	}
	redis.FastForward(stepUpValidity)
	expired, err := store.GetAccessSession(ctx, "rotated")
	if err != nil || expired == nil || expired.MFAVerifiedAt != nil {
		t.Fatalf("expected valid access session without expired step-up: %+v %v", expired, err)
	}
}
