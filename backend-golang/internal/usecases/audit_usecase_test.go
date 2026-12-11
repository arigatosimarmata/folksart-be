package usecases

import (
	"context"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
)

func TestAuditUsecaseRecordAndVerify(t *testing.T) {
	auditRepo := &mockAuditRepo{
		storedLogs: []*domain.AuditLog{
			{
				ID:           "log-1",
				TenantID:     "ten-1",
				PartitionSeq: 1,
				Action:       "INIT",
				Severity:     "INFO",
				CurrentHash:  "hash-001",
				Timestamp:    time.Now().UTC(),
			},
		},
	}
	u := NewAuditUsecase(auditRepo)
	ctx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "usr-admin",
		TenantID:  "ten-1",
		ActorType: "workforce",
	})

	entry, err := u.RecordAction(ctx, "usr-admin", "admin", "POLICY_UPDATE", "pol-1", "INFO", "192.168.1.1")
	if err != nil || entry == nil || entry.TenantID != "ten-1" {
		t.Fatalf("unexpected record action error: %v", err)
	}

	trail, err := u.GetAuditTrail(ctx, "INFO", 10)
	if err != nil || len(trail) != 2 {
		t.Fatalf("expected 2 tenant trail rows, got %d (err: %v)", len(trail), err)
	}

	// Cross-tenant actor sees 0 logs from ten-1
	otherCtx := ctxutil.WithActor(context.Background(), ctxutil.ActorContext{
		UserID:    "usr-other",
		TenantID:  "ten-2",
		ActorType: "workforce",
	})
	otherTrail, err := u.GetAuditTrail(otherCtx, "", 10)
	if err != nil || len(otherTrail) != 0 {
		t.Fatalf("expected 0 cross-tenant audit rows, got %d (err: %v)", len(otherTrail), err)
	}

	signResult, err := u.SignAndVerifyLogs(ctx)
	if err != nil || signResult["chainIntegrity"] != "VALID" || signResult["tenantId"] != "ten-1" {
		t.Fatalf("expected valid tenant chain integrity, got %v (err: %v)", signResult, err)
	}
}
