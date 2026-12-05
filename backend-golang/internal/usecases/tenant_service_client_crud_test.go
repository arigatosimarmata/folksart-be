package usecases

import (
	"context"
	"errors"
	"sync"
	"testing"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/security"
	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

type memServiceClientRepo struct {
	mu      sync.Mutex
	clients map[string]*domain.ServiceClient
}

func newMemServiceClientRepo() *memServiceClientRepo {
	return &memServiceClientRepo{clients: map[string]*domain.ServiceClient{}}
}

func (r *memServiceClientRepo) Create(_ context.Context, sc *domain.ServiceClient) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *sc
	cp.AllowedScopes = append([]string(nil), sc.AllowedScopes...)
	r.clients[sc.ClientID] = &cp
	return nil
}

func (r *memServiceClientRepo) GetByClientID(_ context.Context, clientID string) (*domain.ServiceClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.clients[clientID]; ok {
		cp := *sc
		cp.AllowedScopes = append([]string(nil), sc.AllowedScopes...)
		return &cp, nil
	}
	return nil, nil
}

func (r *memServiceClientRepo) ListByTenant(_ context.Context, tenantID string) ([]domain.ServiceClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.ServiceClient
	for _, sc := range r.clients {
		if sc.TenantID == tenantID {
			cp := *sc
			cp.AllowedScopes = append([]string(nil), sc.AllowedScopes...)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (r *memServiceClientRepo) RotateSecret(_ context.Context, clientID, newPrimaryHash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.clients[clientID]; ok {
		sc.SecretHashSecondary = sc.SecretHashPrimary
		sc.SecretHashPrimary = newPrimaryHash
	}
	return nil
}

func (r *memServiceClientRepo) Revoke(_ context.Context, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.clients[clientID]; ok {
		sc.Status = "revoked"
	}
	return nil
}

func (r *memServiceClientRepo) UpdateClient(_ context.Context, clientID, name string, scopes []string, mtlsThumbprint string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.clients[clientID]; ok {
		if name != "" {
			sc.Name = name
		}
		if scopes != nil {
			sc.AllowedScopes = append([]string(nil), scopes...)
		}
		if mtlsThumbprint != "" {
			sc.MTLSCertThumbprint = mtlsThumbprint
		}
	}
	return nil
}

func (r *memServiceClientRepo) Delete(_ context.Context, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.clients, clientID)
	return nil
}

func (r *memTenantRepo) UpdateTenantProfile(_ context.Context, tenantID, name, dataRegion string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.tenants[tenantID]; ok {
		if name != "" {
			t.Name = name
		}
		if dataRegion != "" {
			t.DataRegion = dataRegion
		}
	}
	return nil
}

func (r *memTenantRepo) ListTenants(_ context.Context, includePurging bool) ([]domain.Tenant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []domain.Tenant
	for _, t := range r.tenants {
		if !includePurging && t.Status == "purging" {
			continue
		}
		out = append(out, *t)
	}
	return out, nil
}

func TestTenantCRUDLifecycle(t *testing.T) {
	mrSess := miniredis.RunT(t)
	mrAuthZ := miniredis.RunT(t)
	sessCli := goredis.NewClient(&goredis.Options{Addr: mrSess.Addr()})
	authzCli := goredis.NewClient(&goredis.Options{Addr: mrAuthZ.Addr()})
	t.Cleanup(func() { _ = sessCli.Close(); _ = authzCli.Close() })

	sessStore := redis.NewSessionStore(sessCli)
	authzCache := redis.NewAuthZCache(authzCli)
	tenantRepo := newMemTenantRepo()
	uc := NewTenantUsecase(tenantRepo, sessStore, authzCache, "folksart_consumer")
	ctx := context.Background()

	// Create
	created, err := uc.CreateTenant(ctx, "arthapay_b2b", "ArthaPay B2B", "ap-southeast-1", map[string]any{"mfa": true})
	if err != nil || created.Slug != "arthapay_b2b" {
		t.Fatalf("CreateTenant failed: %+v err=%v", created, err)
	}

	// List
	list, err := uc.ListTenants(ctx, false)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListTenants expected 2, got %d err=%v", len(list), err)
	}

	// Update
	updated, err := uc.UpdateTenant(ctx, created.ID, "ArthaPay Enterprise", "eu-central-1")
	if err != nil || updated.Name != "ArthaPay Enterprise" || updated.DataRegion != "eu-central-1" {
		t.Fatalf("UpdateTenant failed: %+v err=%v", updated, err)
	}

	// Security Policy & IDP
	ver, err := uc.UpdateSecurityPolicy(ctx, created.ID, map[string]any{"admin_ip_cidr": []string{"10.1.0.0/16"}})
	if err != nil || ver < 2 {
		t.Fatalf("UpdateSecurityPolicy failed: ver=%d err=%v", ver, err)
	}
	if _, err := uc.UpsertOIDCProvider(ctx, created.ID, "okta", "https://idp.example.com", "cid", "sec", ""); err != nil {
		t.Fatalf("UpsertOIDCProvider failed: %v", err)
	}

	// Protected consumer tenant cannot be deleted
	if err := uc.DeleteTenant(ctx, "0193a800-0000-7000-8000-000000000001"); !errors.Is(err, errs.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when deleting protected tenant, got %v", err)
	}

	// Soft-delete created tenant sets status=purging and revokes sessions in Redis
	if err := uc.DeleteTenant(ctx, created.ID); err != nil {
		t.Fatalf("DeleteTenant failed: %v", err)
	}
	got, _ := uc.GetTenant(ctx, created.ID)
	if got.Status != "purging" {
		t.Fatalf("expected status=purging, got %s", got.Status)
	}
	if _, revoked, err := sessStore.GetTenantRevoked(ctx, created.ID); err != nil || !revoked {
		t.Fatalf("expected tenant revoked in Redis session store, revoked=%v err=%v", revoked, err)
	}

	// Purging tenants excluded by default from List
	activeOnly, _ := uc.ListTenants(ctx, false)
	if len(activeOnly) != 1 {
		t.Fatalf("expected 1 active tenant after delete, got %d", len(activeOnly))
	}
}

func TestServiceClientCRUDAndIDOR(t *testing.T) {
	scRepo := newMemServiceClientRepo()
	opaqueMgr := security.NewOpaqueTokenManager("v1", "test-pepper-secret", "")
	uc := NewIntrospectUsecase(nil, nil, nil, scRepo, opaqueMgr, nil, nil, nil)
	ctx := context.Background()

	// Create
	cid, sec1, err := uc.CreateServiceClient(ctx, "tenant-a", "API Gateway", "sha256:abc", []string{"iam:token:introspect"})
	if err != nil || cid == "" || sec1 == "" {
		t.Fatalf("CreateServiceClient failed: %v", err)
	}

	// Authenticate primary secret
	if _, err := uc.AuthenticateServiceClient(ctx, cid, sec1, ""); err != nil {
		t.Fatalf("AuthenticateServiceClient primary failed: %v", err)
	}

	// Read & cross-tenant IDOR check
	got, err := uc.GetServiceClient(ctx, "tenant-a", cid)
	if err != nil || got.Name != "API Gateway" {
		t.Fatalf("GetServiceClient failed: %+v err=%v", got, err)
	}
	if _, err := uc.GetServiceClient(ctx, "tenant-b", cid); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-tenant GetServiceClient, got %v", err)
	}

	// Update
	upd, err := uc.UpdateServiceClient(ctx, "tenant-a", cid, "ArthaPay Gateway", []string{"iam:token:introspect", "ciam:profile:read"}, "sha256:xyz")
	if err != nil || upd.Name != "ArthaPay Gateway" || len(upd.AllowedScopes) != 2 {
		t.Fatalf("UpdateServiceClient failed: %+v err=%v", upd, err)
	}

	// Rotate secret (both sec1 secondary and sec2 primary work)
	sec2, err := uc.RotateServiceClientSecret(ctx, "tenant-a", cid)
	if err != nil || sec2 == sec1 {
		t.Fatalf("RotateServiceClientSecret failed: %v", err)
	}
	if _, err := uc.AuthenticateServiceClient(ctx, cid, sec1, ""); err != nil {
		t.Fatalf("expected secondary secret to still authenticate after rotation: %v", err)
	}
	if _, err := uc.AuthenticateServiceClient(ctx, cid, sec2, ""); err != nil {
		t.Fatalf("expected new primary secret to authenticate: %v", err)
	}

	// Revoke blocks auth and updates
	if err := uc.RevokeServiceClient(ctx, "tenant-a", cid); err != nil {
		t.Fatalf("RevokeServiceClient failed: %v", err)
	}
	if _, err := uc.AuthenticateServiceClient(ctx, cid, sec2, ""); !errors.Is(err, errs.ErrUnauthorized) {
		t.Fatalf("expected revoked client to fail auth, got %v", err)
	}
	if _, err := uc.UpdateServiceClient(ctx, "tenant-a", cid, "New Name", nil, ""); !errors.Is(err, errs.ErrConflict) {
		t.Fatalf("expected ErrConflict updating revoked client, got %v", err)
	}

	// Delete
	if err := uc.DeleteServiceClient(ctx, "tenant-a", cid); err != nil {
		t.Fatalf("DeleteServiceClient failed: %v", err)
	}
	list, _ := uc.ListServiceClients(ctx, "tenant-a")
	if len(list) != 0 {
		t.Fatalf("expected 0 service clients after delete, got %d", len(list))
	}
}
