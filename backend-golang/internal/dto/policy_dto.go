package dto

type PolicyResponse struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Effect          string `json:"effect"`
	ResourcePattern string `json:"resourcePattern"`
	ActionPattern   string `json:"actionPattern"`
	CELExpression   string `json:"celExpression,omitempty"`
	EnforcementMode string `json:"enforcementMode"`
	Priority        int    `json:"priority"`
	IsActive        bool   `json:"isActive"`
	CreatedAt       string `json:"createdAt"`
}

type CreatePolicyRequest struct {
	Name            string `json:"name" validate:"required"`
	Description     string `json:"description"`
	Effect          string `json:"effect"`
	ResourcePattern string `json:"resourcePattern" validate:"required"`
	ActionPattern   string `json:"actionPattern" validate:"required"`
	CELExpression   string `json:"celExpression"`
	EnforcementMode string `json:"enforcementMode"`
	Priority        int    `json:"priority"`
	IsActive        bool   `json:"isActive"`
}

type PolicyEvaluationResponse struct {
	UserID        string          `json:"userId"`
	Resource      string          `json:"resource"`
	Action        string          `json:"action"`
	Decision      string          `json:"decision"`
	Reason        string          `json:"reason,omitempty"`
	MatchedPolicy *PolicyResponse `json:"matchedPolicy,omitempty"`
}

type EvaluatePolicyRequest struct {
	UserID   string `json:"userId" validate:"required"`
	Resource string `json:"resource" validate:"required"`
	Action   string `json:"action" validate:"required"`
}
