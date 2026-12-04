package usecases

import (
	"context"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

func TestAuditUsecaseRecordAndVerify(t *testing.T) {
	auditRepo := &mockAuditRepo{
		storedLogs: []*domain.AuditLog{
			{
				ID:          "log-1",
				Action:      "INIT",
				CurrentHash: "hash-001",
				Timestamp:   time.Now(),
			},
		},
	}
	u := NewAuditUsecase(auditRepo)
	ctx := context.Background()

	log, err := u.RecordAction(ctx, "usr-admin", "admin", "POLICY_UPDATE", "pol-1", "Medium", "192.168.1.1")
	if err != nil || log == nil {
		t.Fatalf("unexpected record action error: %v", err)
	}

	trail, err := u.GetAuditTrail(ctx, "Medium", 10)
	if err != nil {
		t.Fatalf("unexpected get trail error: %v", err)
	}
	_ = trail

	signResult, err := u.SignAndVerifyLogs(ctx)
	if err != nil || signResult["chainIntegrity"] != "VALID" {
		t.Fatalf("expected valid chain integrity, got %v (err: %v)", signResult, err)
	}
}
