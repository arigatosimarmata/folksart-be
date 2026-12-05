package dto

type RegisterV1Request struct {
	TenantSlug string `json:"tenantSlug"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	Phone      string `json:"phone"`
	Password   string `json:"password"`
	Channel    string `json:"channel"`
	AcceptTOS  bool   `json:"acceptTos"`
	TOSVersion string `json:"tosVersion"`
}

type VerifyRegistrationV1Request struct {
	TenantSlug string `json:"tenantSlug"`
	Contact    string `json:"contact"`
	OTPCode    string `json:"otpCode"`
	DeviceName string `json:"deviceName"`
	DeviceType string `json:"deviceType"`
}

type LoginV1Request struct {
	TenantSlug string `json:"tenantSlug"`
	Identifier string `json:"identifier"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTPCode   string `json:"totpCode"`
	DeviceName string `json:"deviceName"`
	DeviceType string `json:"deviceType"`
}

type RefreshV1Request struct {
	RefreshToken string `json:"refreshToken"`
}

type ForgotPasswordRequest struct {
	TenantSlug string `json:"tenantSlug"`
	Email      string `json:"email"`
}

type ResetPasswordRequest struct {
	Email       string `json:"email"`
	OTPCode     string `json:"otpCode"`
	NewPassword string `json:"newPassword"`
	TOTPCode    string `json:"totpCode"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
	TOTPCode        string `json:"totpCode"`
}

type VerifyTOTPRequest struct {
	Code string `json:"code"`
}

type ContactChangeRequest struct {
	Channel         string `json:"channel"`
	NewValue        string `json:"newValue"`
	CurrentPassword string `json:"currentPassword"`
	TOTPCode        string `json:"totpCode"`
}

type ContactChangeVerifyRequest struct {
	Channel string `json:"channel"`
	OTPCode string `json:"otpCode"`
}

type IntrospectRequest struct {
	Token string `json:"token"`
}

type CreateServiceClientRequest struct {
	TenantID           string   `json:"tenantId"`
	Name               string   `json:"name"`
	MTLSCertThumbprint string   `json:"mtlsCertThumbprint"`
	AllowedScopes      []string `json:"allowedScopes"`
}

type CreateTenantRequest struct {
	Slug           string         `json:"slug"`
	Name           string         `json:"name"`
	DataRegion     string         `json:"dataRegion"`
	SecurityPolicy map[string]any `json:"securityPolicy"`
}

type UpdateSecurityPolicyRequest struct {
	SecurityPolicy map[string]any `json:"securityPolicy"`
}

type UpsertIDPRequest struct {
	ProviderAlias string `json:"providerAlias"`
	IssuerURL     string `json:"issuerUrl"`
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret"`
	JWKSUri       string `json:"jwksUri"`
}

type SSOCallbackRequest struct {
	State       string `json:"state"`
	Code        string `json:"code"`
	RedirectURI string `json:"redirectUri"`
}

type TokenV1Response struct {
	AccessToken  string        `json:"accessToken"`
	RefreshToken string        `json:"refreshToken,omitempty"`
	TokenType    string        `json:"tokenType"`
	ExpiresIn    int           `json:"expiresIn"`
	SessionID    string        `json:"sessionId,omitempty"`
	User         *UserResponse `json:"user,omitempty"`
}

type UpdateTenantRequest struct {
	Name       string `json:"name"`
	DataRegion string `json:"dataRegion"`
}

type TenantResponse struct {
	ID                 string         `json:"id"`
	Slug               string         `json:"slug"`
	Name               string         `json:"name"`
	Status             string         `json:"status"`
	DataRegion         string         `json:"dataRegion"`
	TenantAuthZVersion int64          `json:"tenantAuthzVersion"`
	SecurityPolicy     map[string]any `json:"securityPolicy,omitempty"`
	CreatedAt          string         `json:"createdAt"`
	UpdatedAt          string         `json:"updatedAt"`
}

type UpdateServiceClientRequest struct {
	Name               string   `json:"name"`
	AllowedScopes      []string `json:"allowedScopes"`
	MTLSCertThumbprint string   `json:"mtlsCertThumbprint"`
}

// ServiceClientResponse never exposes secret hashes.
type ServiceClientResponse struct {
	ClientID           string   `json:"clientId"`
	TenantID           string   `json:"tenantId"`
	Name               string   `json:"name"`
	AllowedScopes      []string `json:"allowedScopes"`
	MTLSCertThumbprint string   `json:"mtlsCertThumbprint,omitempty"`
	Status             string   `json:"status"`
	HasSecondarySecret bool     `json:"hasSecondarySecret"`
	CreatedAt          string   `json:"createdAt"`
	UpdatedAt          string   `json:"updatedAt"`
}
