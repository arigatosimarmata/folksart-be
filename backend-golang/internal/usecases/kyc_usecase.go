package usecases

import (
	"context"
	"fmt"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
)

type kycUsecase struct {
	kycRepo  domain.KYCRepository
	userRepo domain.UserRepository
}

// NewKYCUsecase creates a new KYCUsecase instance
func NewKYCUsecase(kr domain.KYCRepository, ur domain.UserRepository) domain.KYCUsecase {
	return &kycUsecase{
		kycRepo:  kr,
		userRepo: ur,
	}
}

func (u *kycUsecase) SubmitKYC(ctx context.Context, userID string, documents []domain.KYCDocument) (*domain.KYCStatus, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrBadRequest)
	}

	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}

	now := time.Now()
	verifID := generateRandomID("kyc")
	verification := &domain.KYCVerification{
		ID:              verifID,
		UserID:          userID,
		Status:          "Pending",
		ConfidenceScore: 85,
		SubmittedAt:     now,
	}

	if u.kycRepo != nil {
		if err := u.kycRepo.StoreVerification(ctx, verification); err != nil {
			return nil, err
		}

		for _, doc := range documents {
			doc.ID = generateRandomID("doc")
			doc.VerificationID = verifID
			doc.CreatedAt = now
			_ = u.kycRepo.StoreDocument(ctx, &doc)
		}
	}

	pendingStatus := "Pending"
	_ = u.userRepo.Update(ctx, user)

	return &domain.KYCStatus{
		UserID:      userID,
		Status:      pendingStatus,
		SubmittedAt: &now,
		Documents:   documents,
	}, nil
}

func (u *kycUsecase) GetKYCStatus(ctx context.Context, userID string) (*domain.KYCStatus, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrBadRequest)
	}

	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}

	if u.kycRepo == nil {
		return &domain.KYCStatus{UserID: userID, Status: user.KYCStatus}, nil
	}

	verif, err := u.kycRepo.GetByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if verif == nil {
		return &domain.KYCStatus{UserID: userID, Status: user.KYCStatus}, nil
	}

	return &domain.KYCStatus{
		UserID:          userID,
		Status:          verif.Status,
		SubmittedAt:     &verif.SubmittedAt,
		ReviewedBy:      verif.ReviewerID,
		ReviewedAt:      verif.ReviewedAt,
		Documents:       verif.Documents,
		RejectionReason: verif.ReviewerNote,
	}, nil
}

func (u *kycUsecase) ReviewKYC(ctx context.Context, userID, operator, status, note string) (*domain.KYCStatus, error) {
	if userID == "" || operator == "" || status == "" {
		return nil, fmt.Errorf("%w: userID, operator, and status required", errs.ErrBadRequest)
	}

	user, err := u.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.ErrNotFound
	}

	user.KYCStatus = status
	if err := u.userRepo.Update(ctx, user); err != nil {
		return nil, err
	}

	now := time.Now()
	if u.kycRepo != nil {
		verif, _ := u.kycRepo.GetByUserID(ctx, userID)
		if verif != nil {
			_ = u.kycRepo.UpdateVerificationStatus(ctx, verif.ID, status, operator, note)
		}
	}

	return &domain.KYCStatus{
		UserID:          userID,
		Status:          status,
		ReviewedBy:      &operator,
		ReviewedAt:      &now,
		RejectionReason: &note,
	}, nil
}

func (u *kycUsecase) IssueUploadToken(ctx context.Context, userID string) (map[string]interface{}, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: userID required", errs.ErrBadRequest)
	}

	token := generateRandomID("upl")
	s3Key := fmt.Sprintf("kyc/%s/%s.enc", userID, token)

	return map[string]interface{}{
		"uploadToken": token,
		"s3Key":       s3Key,
		"expiresIn":   900,
		"uploadUrl":   fmt.Sprintf("https://s3.cyberdyne.org/folksart-vault/%s?token=%s", s3Key, token),
	}, nil
}
