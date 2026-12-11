package usecases

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type auditUsecase struct {
	auditRepo domain.AuditRepository
}

// NewAuditUsecase creates a tenant-isolated AuditUsecase instance.
func NewAuditUsecase(ar domain.AuditRepository) domain.AuditUsecase {
	return &auditUsecase{auditRepo: ar}
}

func (u *auditUsecase) RecordAction(ctx context.Context, actorID, actorUsername, action, target, severity, ipAddress string) (*domain.AuditLog, error) {
	actor, hasActor := requireStrictAuthActor(ctx)
	var tenantID string
	if hasActor == nil {
		tenantID = actor.TenantID
		if actorID == "" {
			actorID = actor.UserID
		}
	}
	action = strings.TrimSpace(action)
	target = strings.TrimSpace(target)
	if action == "" || target == "" {
		return nil, fmt.Errorf("%w: action and target required", errs.ErrBadRequest)
	}
	if actorID == "" {
		return nil, fmt.Errorf("%w: authenticated actor context required", errs.ErrForbidden)
	}
	if actorUsername == "" {
		actorUsername = actorID
	}
	if severity == "" {
		severity = "INFO"
	}
	if ipAddress == "" {
		ipAddress = "0.0.0.0"
	}

	entry := &domain.AuditLog{
		ID:             newUserUUIDv7(),
		TenantID:       tenantID,
		Timestamp:      time.Now().UTC(),
		ActorID:        actorID,
		ActorUsername:  actorUsername,
		Action:         action,
		TargetResource: target,
		Severity:       severity,
		Outcome:        "success",
		IPAddress:      ipAddress,
	}

	if u.auditRepo != nil {
		if err := u.auditRepo.Store(ctx, entry); err != nil {
			return nil, err
		}
	}

	return entry, nil
}

func (u *auditUsecase) GetAuditTrail(ctx context.Context, severity string, limit int) ([]domain.AuditLog, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.auditRepo == nil {
		return []domain.AuditLog{}, nil
	}
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	filter := domain.AuditFilter{
		TenantID: actor.TenantID,
		Severity: strings.TrimSpace(severity),
		Limit:    limit,
	}
	return u.auditRepo.List(ctx, filter)
}

func (u *auditUsecase) SignAndVerifyLogs(ctx context.Context) (map[string]interface{}, error) {
	actor, err := requireStrictAuthActor(ctx)
	if err != nil {
		return nil, err
	}
	if u.auditRepo == nil {
		return map[string]interface{}{"status": "UNAVAILABLE"}, nil
	}

	latest, err := u.auditRepo.GetLatestLogInTenant(ctx, actor.TenantID)
	if err != nil {
		return nil, err
	}

	logs, err := u.auditRepo.List(ctx, domain.AuditFilter{
		TenantID: actor.TenantID,
		Limit:    200,
	})
	if err != nil {
		return nil, err
	}

	integrity := "VALID"
	latestHash := "GENESIS"
	var latestSeq uint64
	if latest != nil {
		latestHash = latest.CurrentHash
		latestSeq = latest.PartitionSeq
	}
	for i := range logs {
		if logs[i].CurrentHash == "" {
			integrity = "INVALID"
			break
		}
		if logs[i].PreviousHash != "" {
			expected := domain.ComputeAuditRecordHash(&logs[i])
			if expected != logs[i].CurrentHash {
				integrity = "INVALID"
				break
			}
		}
	}

	return map[string]interface{}{
		"chainIntegrity":     integrity,
		"tenantId":           actor.TenantID,
		"latestPartitionSeq": latestSeq,
		"latestRecordHash":   latestHash,
		"latestBlockHash":    latestHash,
		"verifiedCount":      len(logs),
		"algorithm":          "SHA-256",
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func jsonMarshalHelper(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
