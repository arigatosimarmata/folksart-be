package usecases

import (
	"context"
	"testing"
	"time"

	"folksart-be/backend-golang/internal/domain"
)

type mockKYCRepo struct {
	verifications map[string]*domain.KYCVerification
	documents     map[string][]domain.KYCDocument
}

func (m *mockKYCRepo) GetByUserID(ctx context.Context, userID string) (*domain.KYCVerification, error) {
	for _, v := range m.verifications {
		if v.UserID == userID {
			return v, nil
		}
	}
	return nil, nil
}

func (m *mockKYCRepo) StoreVerification(ctx context.Context, kyc *domain.KYCVerification) error {
	m.verifications[kyc.ID] = kyc
	return nil
}

func (m *mockKYCRepo) UpdateVerificationStatus(ctx context.Context, id, status, reviewerID, note string) error {
	if v, ok := m.verifications[id]; ok {
		v.Status = status
		v.ReviewerID = &reviewerID
		v.ReviewerNote = &note
		now := time.Now()
		v.ReviewedAt = &now
	}
	return nil
}

func (m *mockKYCRepo) StoreDocument(ctx context.Context, doc *domain.KYCDocument) error {
	m.documents[doc.VerificationID] = append(m.documents[doc.VerificationID], *doc)
	return nil
}

func (m *mockKYCRepo) ListDocumentsByVerificationID(ctx context.Context, verificationID string) ([]domain.KYCDocument, error) {
	return m.documents[verificationID], nil
}

func TestKYCUsecaseSubmitAndReview(t *testing.T) {
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-1": {ID: "usr-1", Name: "Alice", KYCStatus: "Pending"},
		},
	}
	kycRepo := &mockKYCRepo{
		verifications: make(map[string]*domain.KYCVerification),
		documents:     make(map[string][]domain.KYCDocument),
	}
	u := NewKYCUsecase(kycRepo, userRepo)
	ctx := context.Background()

	status, err := u.SubmitKYC(ctx, "usr-1", []domain.KYCDocument{
		{DocType: "KTP", FileName: "ktp.jpg", SHA256Hash: "abcd1234"},
	})
	if err != nil || status == nil || status.Status != "Pending" {
		t.Fatalf("unexpected submit KYC error: %v", err)
	}

	curStatus, err := u.GetKYCStatus(ctx, "usr-1")
	if err != nil || curStatus == nil {
		t.Fatalf("failed to get KYC status: %v", err)
	}

	reviewed, err := u.ReviewKYC(ctx, "usr-1", "officer-1", "Verified", "Valid government ID verified")
	if err != nil || reviewed.Status != "Verified" {
		t.Fatalf("failed to review KYC: %v", err)
	}

	if userRepo.users["usr-1"].KYCStatus != "Verified" {
		t.Errorf("expected user KYC status updated to Verified")
	}
}

func TestKYCUsecaseUploadToken(t *testing.T) {
	u := NewKYCUsecase(&mockKYCRepo{}, &mockUserRepo{})
	ctx := context.Background()

	tokenMap, err := u.IssueUploadToken(ctx, "usr-1")
	if err != nil || tokenMap["uploadToken"] == "" {
		t.Fatalf("failed to issue upload token: %v", err)
	}
}
