package dto

type AccessRequestApprovalDTO struct {
	ID           string `json:"id"`
	ApproverID   string `json:"approverId"`
	ApproverName string `json:"approverName,omitempty"`
	StepName     string `json:"stepName"`
	Decision     string `json:"decision"`
	Note         string `json:"note,omitempty"`
	ReviewedAt   string `json:"reviewedAt"`
}

type AccessRequestResponse struct {
	ID                 string                     `json:"id"`
	UserID             string                     `json:"userId"`
	UserName           string                     `json:"userName"`
	RoleID             string                     `json:"roleId"`
	RoleName           string                     `json:"roleName"`
	DelegateApproverID *string                    `json:"delegateApproverId,omitempty"`
	Reason             string                     `json:"reason"`
	DurationHours      int                        `json:"durationHours"`
	Status             string                     `json:"status"`
	CurrentStep        string                     `json:"currentStep"`
	RequestedAt        string                     `json:"requestedAt"`
	ExpiresAt          *string                    `json:"expiresAt,omitempty"`
	Approvals          []AccessRequestApprovalDTO `json:"approvals,omitempty"`
}

type CreateAccessRequest struct {
	UserID             string `json:"userId,omitempty"`
	RoleID             string `json:"roleId" validate:"required"`
	Reason             string `json:"reason" validate:"required"`
	DurationHours      int    `json:"durationHours"`
	DelegateApproverID string `json:"delegateApproverId,omitempty"`
	MultiStage         bool   `json:"multiStage,omitempty"`
}

type DelegateAccessRequest struct {
	DelegateApproverID string `json:"delegateApproverId" validate:"required"`
}

type ApproveAccessRequest struct {
	Operator string `json:"operator,omitempty"`
	Note     string `json:"note"`
}

type RejectAccessRequest struct {
	Operator string `json:"operator,omitempty"`
	Reason   string `json:"reason" validate:"required"`
}

type NotificationRuleResponse struct {
	ID              string   `json:"id"`
	TenantID        string   `json:"tenantId,omitempty"`
	Name            string   `json:"name"`
	Trigger         string   `json:"trigger"`
	Severity        string   `json:"severity"`
	Channels        []string `json:"channels"`
	FallbackChannel string   `json:"fallbackChannel,omitempty"`
	Active          bool     `json:"active"`
	CreatedAt       string   `json:"createdAt"`
}

type CreateNotificationRuleRequest struct {
	Name            string   `json:"name" validate:"required"`
	Trigger         string   `json:"trigger,omitempty"`
	Severity        string   `json:"severity" validate:"required"`
	Channels        []string `json:"channels" validate:"required"`
	FallbackChannel string   `json:"fallbackChannel,omitempty"`
	Active          *bool    `json:"active,omitempty"`
}

type NotificationResponse struct {
	ID        string `json:"id"`
	TenantID  string `json:"tenantId,omitempty"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Severity  string `json:"severity"`
	Status    string `json:"status,omitempty"`
	Read      bool   `json:"read"`
	CreatedAt string `json:"createdAt"`
}
