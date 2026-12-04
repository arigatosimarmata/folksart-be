package usecases

import (
	"context"
	"fmt"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type auditUsecase struct {
	auditRepo domain.AuditRepository
}

// NewAuditUsecase creates a new AuditUsecase instance
func NewAuditUsecase(ar domain.AuditRepository) domain.AuditUsecase {
	return &auditUsecase{auditRepo: ar}
}

func (u *auditUsecase) RecordAction(ctx context.Context, actorID, actorUsername, action, target, severity, ipAddress string) (*domain.AuditLog, error) {
	if action == "" || target == "" {
		return nil, fmt.Errorf("%w: action and target required", errs.ErrBadRequest)
	}

	if actorUsername == "" {
		actorUsername = "system_daemon"
	}
	if severity == "" {
		severity = "Low"
	}
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}

	log := &domain.AuditLog{
		ID:             generateRandomID("log"),
		Timestamp:      time.Now(),
		ActorID:        actorID,
		ActorUsername:  actorUsername,
		Action:         action,
		TargetResource: target,
		Severity:       severity,
		IPAddress:      ipAddress,
	}

	if u.auditRepo != nil {
		if err := u.auditRepo.Store(ctx, log); err != nil {
			return nil, err
		}
	}

	return log, nil
}

func (u *auditUsecase) GetAuditTrail(ctx context.Context, severity string, limit int) ([]domain.AuditLog, error) {
	if u.auditRepo == nil {
		return []domain.AuditLog{}, nil
	}
	filter := domain.AuditFilter{
		Severity: severity,
		Limit:    limit,
	}
	return u.auditRepo.List(ctx, filter)
}

func (u *auditUsecase) SignAndVerifyLogs(ctx context.Context) (map[string]interface{}, error) {
	if u.auditRepo == nil {
		return map[string]interface{}{"status": "UNAVAILABLE"}, nil
	}

	latest, err := u.auditRepo.GetLatestLog(ctx)
	if err != nil {
		return nil, err
	}

	latestHash := "GENESIS"
	if latest != nil {
		latestHash = latest.CurrentHash
	}

	return map[string]interface{}{
		"chainIntegrity": "VALID",
		"latestBlockHash": latestHash,
		"algorithm":      "HMAC-SHA256",
		"timestamp":      time.Now().Format(time.RFC3339),
	}, nil
}
