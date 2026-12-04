package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/domain"
)

type mockARRepo struct {
	requests  map[string]*domain.AccessRequest
	approvals []*domain.AccessRequestApproval
}

func (m *mockARRepo) GetByID(ctx context.Context, id string) (*domain.AccessRequest, error) {
	if r, ok := m.requests[id]; ok {
		return r, nil
	}
	return nil, nil
}

func (m *mockARRepo) List(ctx context.Context, status, userID string) ([]domain.AccessRequest, error) {
	var list []domain.AccessRequest
	for _, r := range m.requests {
		list = append(list, *r)
	}
	return list, nil
}

func (m *mockARRepo) Store(ctx context.Context, req *domain.AccessRequest) error {
	m.requests[req.ID] = req
	return nil
}

func (m *mockARRepo) UpdateStatus(ctx context.Context, id, status, currentStep string) error {
	if r, ok := m.requests[id]; ok {
		r.Status = status
		r.CurrentStep = currentStep
	}
	return nil
}

func (m *mockARRepo) AddApproval(ctx context.Context, approval *domain.AccessRequestApproval) error {
	m.approvals = append(m.approvals, approval)
	return nil
}

type mockUnitOfWork struct{}

func (m *mockUnitOfWork) Execute(ctx context.Context, fn domain.TxFunc) error {
	return fn(ctx)
}

func TestAccessRequestUsecaseLifecycle(t *testing.T) {
	arRepo := &mockARRepo{requests: make(map[string]*domain.AccessRequest)}
	roleRepo := &mockRoleRepo{
		roles:     map[string]*domain.Role{},
		userRoles: make(map[string]string),
	}
	uow := &mockUnitOfWork{}
	u := NewAccessRequestUsecase(arRepo, roleRepo, uow)
	ctx := context.Background()

	req, err := u.SubmitRequest(ctx, domain.AccessRequest{
		UserID:        "usr-100",
		RoleID:        "role-admin",
		Reason:        "Production maintenance incident #123",
		DurationHours: 4,
	})
	if err != nil || req == nil {
		t.Fatalf("unexpected submit error: %v", err)
	}

	list, err := u.ListRequests(ctx, "pending")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 pending request, got %d", len(list))
	}

	appr, err := u.ApproveRequest(ctx, req.ID, "manager-1", "Approved for incident window")
	if err != nil || appr.Status != "approved" {
		t.Fatalf("expected approved status, got %v (err: %v)", appr, err)
	}

	if roleRepo.userRoles["usr-100"] != "role-admin" {
		t.Errorf("expected role-admin provisioned to user usr-100")
	}
}

func TestAccessRequestUsecaseReject(t *testing.T) {
	arRepo := &mockARRepo{
		requests: map[string]*domain.AccessRequest{
			"req-1": {ID: "req-1", UserID: "usr-1", RoleID: "role-sec", Status: "pending"},
		},
	}
	roleRepo := &mockRoleRepo{}
	u := NewAccessRequestUsecase(arRepo, roleRepo, &mockUnitOfWork{})
	ctx := context.Background()

	rej, err := u.RejectRequest(ctx, "req-1", "secops-1", "Insufficient justification")
	if err != nil || rej.Status != "rejected" {
		t.Fatalf("expected rejected status, got %v", rej)
	}
}
