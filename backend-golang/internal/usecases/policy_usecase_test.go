package usecases

import (
	"context"
	"testing"

	"folksart-be/backend-golang/internal/domain"
)

type mockPolicyRepo struct {
	policies map[string]*domain.Policy
}

func (m *mockPolicyRepo) GetByID(ctx context.Context, id string) (*domain.Policy, error) {
	if p, ok := m.policies[id]; ok {
		return p, nil
	}
	return nil, nil
}

func (m *mockPolicyRepo) List(ctx context.Context, tenantID string, activeOnly bool) ([]domain.Policy, error) {
	var list []domain.Policy
	for _, p := range m.policies {
		list = append(list, *p)
	}
	return list, nil
}

func (m *mockPolicyRepo) Store(ctx context.Context, policy *domain.Policy) error {
	m.policies[policy.ID] = policy
	return nil
}

func (m *mockPolicyRepo) Update(ctx context.Context, policy *domain.Policy) error {
	m.policies[policy.ID] = policy
	return nil
}

func (m *mockPolicyRepo) Delete(ctx context.Context, id string) error {
	delete(m.policies, id)
	return nil
}

func TestPolicyUsecaseEvaluate(t *testing.T) {
	policyRepo := &mockPolicyRepo{policies: make(map[string]*domain.Policy)}
	userRepo := &mockUserRepo{
		users: map[string]*domain.IAMUser{
			"usr-admin": {ID: "usr-admin", Role: "Administrator", Status: "Active"},
			"usr-banned": {ID: "usr-banned", Role: "End User", Status: "Banned"},
			"usr-risky":  {ID: "usr-risky", Role: "End User", Status: "Active", RiskScore: 85},
			"usr-safe":   {ID: "usr-safe", Role: "End User", Status: "Active", RiskScore: 10},
		},
	}
	u := NewPolicyUsecase(policyRepo, userRepo)
	ctx := context.Background()

	tests := []struct {
		name             string
		userID           string
		resource         string
		action           string
		expectedDecision string
	}{
		{"Administrator superuser allow", "usr-admin", "finance:records", "read", "allow"},
		{"Banned user deny", "usr-banned", "directory:users", "read", "deny"},
		{"High risk finance access deny", "usr-risky", "finance:payroll", "read", "deny"},
		{"Standard low risk access allow", "usr-safe", "portal:dashboard", "read", "allow"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := u.Evaluate(ctx, tt.userID, tt.resource, tt.action)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Decision != tt.expectedDecision {
				t.Errorf("expected decision %s, got %s", tt.expectedDecision, res.Decision)
			}
		})
	}
}

func TestPolicyUsecaseCRUD(t *testing.T) {
	policyRepo := &mockPolicyRepo{policies: make(map[string]*domain.Policy)}
	userRepo := &mockUserRepo{users: make(map[string]*domain.IAMUser)}
	u := NewPolicyUsecase(policyRepo, userRepo)
	ctx := context.Background()

	p, err := u.CreatePolicy(ctx, domain.Policy{
		Name:            "Finance Policy",
		ResourcePattern: "finance:*",
		ActionPattern:   "read",
	})
	if err != nil || p == nil {
		t.Fatalf("unexpected error creating policy: %v", err)
	}

	list, err := u.ListPolicies(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(list))
	}

	p.Name = "Updated Finance Policy"
	updated, err := u.UpdatePolicy(ctx, p.ID, *p)
	if err != nil || updated.Name != "Updated Finance Policy" {
		t.Errorf("failed to update policy: %v", err)
	}

	if err := u.DeletePolicy(ctx, p.ID); err != nil {
		t.Errorf("failed to delete policy: %v", err)
	}
}
