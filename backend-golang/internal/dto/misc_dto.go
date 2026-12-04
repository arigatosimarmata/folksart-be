package dto

type AccessRequestResponse struct {
	ID            string  `json:"id"`
	UserID        string  `json:"userId"`
	UserName      string  `json:"userName"`
	RoleID        string  `json:"roleId"`
	RoleName      string  `json:"roleName"`
	Reason        string  `json:"reason"`
	DurationHours int     `json:"durationHours"`
	Status        string  `json:"status"`
	CurrentStep   string  `json:"currentStep"`
	RequestedAt   string  `json:"requestedAt"`
	ExpiresAt     *string `json:"expiresAt,omitempty"`
}

type CreateAccessRequest struct {
	UserID        string `json:"userId" validate:"required"`
	RoleID        string `json:"roleId" validate:"required"`
	Reason        string `json:"reason" validate:"required"`
	DurationHours int    `json:"durationHours"`
}

type ApproveAccessRequest struct {
	Operator string `json:"operator" validate:"required"`
	Note     string `json:"note"`
}

type RejectAccessRequest struct {
	Operator string `json:"operator" validate:"required"`
	Reason   string `json:"reason" validate:"required"`
}

type NotificationRuleResponse struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Trigger   string   `json:"trigger"`
	Severity  string   `json:"severity"`
	Channels  []string `json:"channels"`
	Active    bool     `json:"active"`
	CreatedAt string   `json:"createdAt"`
}

type CreateNotificationRuleRequest struct {
	Name     string   `json:"name" validate:"required"`
	Trigger  string   `json:"trigger" validate:"required"`
	Severity string   `json:"severity" validate:"required"`
	Channels []string `json:"channels" validate:"required"`
	Active   bool     `json:"active"`
}

type NotificationResponse struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Severity  string `json:"severity"`
	Read      bool   `json:"read"`
	CreatedAt string `json:"createdAt"`
}
