package domain

import (
	"context"
	"time"
)

type ServiceClient struct {
	ID                  string
	TenantID            string
	ClientID            string
	Name                string
	SecretHashPrimary   string
	SecretHashSecondary string
	MTLSCertThumbprint  string
	AllowedScopes       []string
	Status              string // "active" | "revoked"
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type IntrospectionResponse struct {
	Active          bool     `json:"active"`
	Sub             string   `json:"sub,omitempty"`
	Tid             string   `json:"tid,omitempty"`
	ActorType       string   `json:"actor_type,omitempty"`
	AuthVer         int64    `json:"auth_ver,omitempty"`
	DeviceID        string   `json:"device_id,omitempty"`
	MFAVerifiedAt   string   `json:"mfa_verified_at,omitempty"`
	CoolingOffUntil string   `json:"cooling_off_until,omitempty"`
	KYCStatus       string   `json:"kyc_status,omitempty"`
	RiskScore       int      `json:"risk_score,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	Exp             int64    `json:"exp,omitempty"`
	PhantomJWT      string   `json:"phantom_jwt,omitempty"`
}

type ServiceClientRepository interface {
	Create(ctx context.Context, sc *ServiceClient) error
	GetByClientID(ctx context.Context, clientID string) (*ServiceClient, error)
	ListByTenant(ctx context.Context, tenantID string) ([]ServiceClient, error)
	RotateSecret(ctx context.Context, clientID, newPrimaryHash string) error
	Revoke(ctx context.Context, clientID string) error
	UpdateClient(ctx context.Context, clientID, name string, scopes []string, mtlsThumbprint string) error
	Delete(ctx context.Context, clientID string) error
}
