package dto

type AuditLogResponse struct {
	ID           string `json:"id"`
	TenantID     string `json:"tenantId,omitempty"`
	PartitionSeq uint64 `json:"partitionSeq,omitempty"`
	Timestamp    string `json:"timestamp"`
	ActorID      string `json:"actorId"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	Target       string `json:"target"`
	Severity     string `json:"severity"`
	Outcome      string `json:"outcome,omitempty"`
	TraceID      string `json:"traceId,omitempty"`
	IPAddress    string `json:"ipAddress"`
	PreviousHash string `json:"previousHash,omitempty"`
	CurrentHash  string `json:"currentHash"`
}
