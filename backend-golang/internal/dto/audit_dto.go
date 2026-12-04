package dto

type AuditLogResponse struct {
	ID             string `json:"id"`
	Timestamp      string `json:"timestamp"`
	ActorID        string `json:"actorId"`
	Actor          string `json:"actor"`
	Action         string `json:"action"`
	Target         string `json:"target"`
	Severity       string `json:"severity"`
	IPAddress      string `json:"ipAddress"`
	PreviousHash   string `json:"previousHash"`
	CurrentHash    string `json:"currentHash"`
}

type CreateAuditLogRequest struct {
	ActorID  string `json:"actorId"`
	Actor    string `json:"actor" validate:"required"`
	Action   string `json:"action" validate:"required"`
	Target   string `json:"target"`
	Severity string `json:"severity" validate:"required"`
}
