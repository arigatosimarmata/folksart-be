package domain

import (
	"context"
	"time"
)

type Policy struct {
	ID              string
	Name            string
	Description     string
	Effect          string // allow, deny
	ResourcePattern string
	ActionPattern   string
	CELExpression   string
	EnforcementMode string // dry_run, enforced
	Priority        int
	IsActive        bool
	TenantID        string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type PolicyEvaluation struct {
	UserID        string
	Resource      string
	Action        string
	Decision      string // allow, deny
	MatchedPolicy *Policy
	Reason        string
}

type PolicyValidationResult struct {
	PolicyID        string `json:"policyId"`
	Valid           bool   `json:"valid"`
	SyntaxError     string `json:"syntaxError,omitempty"`
	Matched         bool   `json:"matched"`
	DryRunDecision  string `json:"dryRunDecision,omitempty"`
	EnforcementMode string `json:"enforcementMode"`
}

type PolicyRepository interface {
	GetByID(ctx context.Context, id string) (*Policy, error)
	List(ctx context.Context, tenantID string, activeOnly bool) ([]Policy, error)
	Store(ctx context.Context, policy *Policy) error
	Update(ctx context.Context, policy *Policy) error
	Delete(ctx context.Context, id string) error
}

type PolicyUsecase interface {
	ListPolicies(ctx context.Context) ([]Policy, error)
	CreatePolicy(ctx context.Context, p Policy) (*Policy, error)
	UpdatePolicy(ctx context.Context, id string, p Policy) (*Policy, error)
	DeletePolicy(ctx context.Context, id string) error
	Evaluate(ctx context.Context, userID, resource, action string) (*PolicyEvaluation, error)
}

type PolicyPhase3Usecase interface {
	ValidatePolicy(ctx context.Context, id, userID, resource, action string) (*PolicyValidationResult, error)
}
