package usecases

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
)

type SCIMUserResource struct {
	Schemas    []string          `json:"schemas"`
	ID         string            `json:"id"`
	UserName   string            `json:"userName"`
	DisplayName string           `json:"displayName"`
	Active     bool              `json:"active"`
	Emails     []SCIMEmailEntry  `json:"emails,omitempty"`
	Department string            `json:"department,omitempty"`
	Roles      []string          `json:"roles,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
}

type SCIMEmailEntry struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

type SCIMUsecase struct {
	tenantRepo    domain.TenantRepository
	tenantSCIM    domain.TenantSCIMRepository
	scimRepo      domain.SCIMRepository
	userRepo      domain.UserRepository
	roleRepo      domain.RoleRepository
	authZRepo     domain.AuthZRepository
	sessionRepo   domain.SessionRepository
	sessionStore  domain.SessionStore
	epochPub      *AuthZEpochPublisher
	kms           security.KMSProvider
	blindIndexKey []byte
	uow           domain.UnitOfWork
}

func NewSCIMUsecase(
	tenantRepo domain.TenantRepository,
	scimRepo domain.SCIMRepository,
	userRepo domain.UserRepository,
	roleRepo domain.RoleRepository,
	authZRepo domain.AuthZRepository,
	sessionRepo domain.SessionRepository,
	sessionStore domain.SessionStore,
	epochPub *AuthZEpochPublisher,
	kms security.KMSProvider,
	blindIndexKey []byte,
	uow domain.UnitOfWork,
) *SCIMUsecase {
	var ts domain.TenantSCIMRepository
	if r, ok := tenantRepo.(domain.TenantSCIMRepository); ok {
		ts = r
	}
	return &SCIMUsecase{
		tenantRepo:    tenantRepo,
		tenantSCIM:    ts,
		scimRepo:      scimRepo,
		userRepo:      userRepo,
		roleRepo:      roleRepo,
		authZRepo:     authZRepo,
		sessionRepo:   sessionRepo,
		sessionStore:  sessionStore,
		epochPub:      epochPub,
		kms:           kms,
		blindIndexKey: blindIndexKey,
		uow:           uow,
	}
}

func (u *SCIMUsecase) AuthenticateSCIM(ctx context.Context, rawBearer, callerIP string) (string, error) {
	if u.tenantSCIM == nil || strings.TrimSpace(rawBearer) == "" {
		return "", errs.ErrUnauthorized
	}
	hash := sha256Hex(strings.TrimSpace(rawBearer))
	cfg, err := u.tenantSCIM.FindIDPConfigBySCIMTokenHash(ctx, hash)
	if err != nil {
		return "", errs.ErrServiceUnavailable
	}
	if cfg == nil || !cfg.IsActive {
		return "", errs.ErrUnauthorized
	}
	if strings.TrimSpace(cfg.IPAllowlistJSON) != "" {
		var allow []string
		if err := json.Unmarshal([]byte(cfg.IPAllowlistJSON), &allow); err == nil && len(allow) > 0 {
			if !ipInAllowlist(callerIP, allow) {
				return "", fmt.Errorf("%w: SCIM caller IP %s not in tenant IP allowlist", errs.ErrForbidden, callerIP)
			}
		}
	}
	tenant, err := u.tenantRepo.GetTenantByID(ctx, cfg.TenantID)
	if err != nil || tenant == nil || tenant.Status != "active" {
		return "", errs.ErrForbidden
	}
	return cfg.TenantID, nil
}

func (u *SCIMUsecase) ListUsers(ctx context.Context, tenantID string, startIndex, count int) (map[string]any, error) {
	if startIndex < 1 {
		startIndex = 1
	}
	if count <= 0 || count > 100 {
		count = 50
	}
	users, total, err := u.scimRepo.ListWorkforceUsersInTenant(ctx, tenantID, count, startIndex-1)
	if err != nil {
		return nil, err
	}
	resources := make([]SCIMUserResource, 0, len(users))
	for i := range users {
		u.decryptEmail(ctx, &users[i])
		resources = append(resources, toSCIMResource(&users[i]))
	}
	return map[string]any{
		"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": total,
		"startIndex":   startIndex,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	}, nil
}

func (u *SCIMUsecase) GetUser(ctx context.Context, tenantID, userID string) (*SCIMUserResource, error) {
	user, m, err := u.scimRepo.GetWorkforceUserInTenant(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if user == nil || m == nil {
		return nil, errs.ErrNotFound
	}
	u.decryptEmail(ctx, user)
	if m.Status != "active" {
		user.Status = "Deactivated"
	}
	res := toSCIMResource(user)
	return &res, nil
}

func (u *SCIMUsecase) CreateUser(ctx context.Context, tenantID, email, displayName, department string, active bool, roleNames []string) (*SCIMUserResource, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || !isEmailContact(normEmail) {
		return nil, fmt.Errorf("%w: valid email/userName required", errs.ErrValidation)
	}
	displayName = nonEmpty(strings.TrimSpace(displayName), strings.Split(normEmail, "@")[0])
	department = nonEmpty(strings.TrimSpace(department), "Workforce")
	emailBlind := security.BlindIndex(u.blindIndexKey, normEmail)
	now := time.Now().UTC()

	var user *domain.IAMUser
	var memID string
	var newMemberVer int64
	err := runInTx(ctx, u.uow, func(txCtx context.Context) error {
		existing, err := u.userRepo.GetByEmailBlindIdx(txCtx, emailBlind)
		if err != nil {
			return err
		}
		if existing != nil {
			user = existing
		} else {
			dek, dekRef, err := u.kms.GenerateWrappedDEK(txCtx)
			if err != nil {
				return err
			}
			emailEnc, err := security.EncryptPII(dek, normEmail)
			if err != nil {
				return err
			}
			uid := newUUIDv7String()
			status := "Active"
			if !active {
				status = "Deactivated"
			}
			user = &domain.IAMUser{
				ID:              uid,
				DefaultTenantID: tenantID,
				TenantID:        tenantID,
				Name:            displayName,
				Username:        buildUsername(displayName, uid),
				Email:           normEmail,
				EmailBlindIdx:   emailBlind,
				EmailEnc:        emailEnc,
				UserType:        "workforce",
				Status:          status,
				KYCStatus:       "Verified",
				Department:      department,
				UserDEKKMSRef:   dekRef,
				IsVerified:      true,
				CreatedAt:       now,
				UpdatedAt:       now,
			}
			if err := u.userRepo.Store(txCtx, user); err != nil {
				return err
			}
		}

		mem, err := u.tenantRepo.GetMembership(txCtx, tenantID, user.ID)
		if err != nil {
			return err
		}
		memStatus := "active"
		if !active {
			memStatus = "offboarded"
		}
		if mem == nil {
			memID = newUUIDv7String()
			if err := u.tenantRepo.CreateMembership(txCtx, &domain.TenantMembership{
				ID:         memID,
				TenantID:   tenantID,
				UserID:     user.ID,
				Status:     memStatus,
				Department: department,
			}); err != nil {
				return err
			}
		} else {
			memID = mem.ID
			newMemberVer, err = u.tenantRepo.UpdateMembershipStatusAndBumpEpoch(txCtx, mem.ID, memStatus, department)
			if err != nil {
				return err
			}
		}

		if u.roleRepo != nil && len(roleNames) > 0 {
			for _, rn := range roleNames {
				role, rErr := u.roleRepo.GetByNameInTenant(txCtx, tenantID, strings.TrimSpace(rn))
				if rErr != nil || role == nil {
					continue
				}
				newMemberVer, err = u.roleRepo.AssignRoleAndBumpMemberEpoch(txCtx, &domain.UserRole{
					ID:           newUUIDv7String(),
					TenantID:     tenantID,
					MembershipID: memID,
					UserID:       user.ID,
					RoleID:       role.ID,
					Source:       "scim",
					AssignedBy:   "scim",
					CreatedAt:    now,
				})
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, tenantID, user.ID, memID, newMemberVer)
	}
	res := toSCIMResource(user)
	res.Roles = roleNames
	return &res, nil
}

func (u *SCIMUsecase) PatchOrPutUser(
	ctx context.Context,
	tenantID, userID string,
	active *bool,
	displayName, department string,
	offboardAll bool,
) (*SCIMUserResource, error) {
	user, mem, err := u.scimRepo.GetWorkforceUserInTenant(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if user == nil || mem == nil {
		return nil, errs.ErrNotFound
	}

	var (
		sessions     []domain.Session
		newMemberVer int64
	)
	err = runInTx(ctx, u.uow, func(txCtx context.Context) error {
		if strings.TrimSpace(displayName) != "" {
			user.Name = strings.TrimSpace(displayName)
		}
		if strings.TrimSpace(department) != "" {
			user.Department = strings.TrimSpace(department)
		}
		nextMemStatus := mem.Status
		if active != nil {
			if *active {
				user.Status = "Active"
				nextMemStatus = "active"
			} else {
				user.Status = "Deactivated"
				nextMemStatus = "offboarded"
				if err := u.scimRepo.DeleteSCIMRolesForMembership(txCtx, mem.ID, offboardAll); err != nil {
					return err
				}
				if u.sessionRepo != nil {
					sessions, err = u.sessionRepo.ListByUserID(txCtx, user.ID)
					if err != nil {
						return err
					}
					if err := u.sessionRepo.RevokeByUserInTenant(txCtx, tenantID, user.ID); err != nil {
						return err
					}
				}
			}
		}
		if err := u.userRepo.Update(txCtx, user); err != nil {
			return err
		}
		var bumpErr error
		newMemberVer, bumpErr = u.tenantRepo.UpdateMembershipStatusAndBumpEpoch(txCtx, mem.ID, nextMemStatus, user.Department)
		return bumpErr
	})
	if err != nil {
		return nil, err
	}

	if active != nil && !*active && u.sessionStore != nil {
		for _, s := range sessions {
			if s.TenantID == tenantID {
				_ = u.sessionStore.RevokeFamily(ctx, s.FamilyID)
				_ = u.sessionStore.RemoveDeviceSlot(ctx, s.UserID, s.DeviceID)
			}
		}
	}
	if newMemberVer > 0 && u.epochPub != nil {
		u.epochPub.PublishMemberEpoch(ctx, tenantID, user.ID, mem.ID, newMemberVer)
	}
	u.decryptEmail(ctx, user)
	res := toSCIMResource(user)
	return &res, nil
}

func (u *SCIMUsecase) decryptEmail(ctx context.Context, user *domain.IAMUser) {
	if user == nil || u.kms == nil || user.UserDEKKMSRef == "" || user.UserDEKKMSRef == "ERASED" {
		return
	}
	dek, err := u.kms.UnwrapDEK(ctx, user.UserDEKKMSRef)
	if err != nil {
		return
	}
	if dec, err := security.DecryptPII(dek, user.EmailEnc); err == nil {
		user.Email = dec
	}
}

func toSCIMResource(u *domain.IAMUser) SCIMUserResource {
	active := strings.EqualFold(u.Status, "Active")
	res := SCIMUserResource{
		Schemas:     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		ID:          u.ID,
		UserName:    nonEmpty(u.Email, u.Username),
		DisplayName: u.Name,
		Active:      active,
		Department:  u.Department,
		Meta: map[string]string{
			"resourceType": "User",
			"created":      u.CreatedAt.UTC().Format(time.RFC3339),
		},
	}
	if u.Email != "" {
		res.Emails = []SCIMEmailEntry{{Value: u.Email, Primary: true}}
	}
	return res
}

func ipInAllowlist(callerIP string, allow []string) bool {
	ip := net.ParseIP(strings.TrimSpace(callerIP))
	if ip == nil {
		return false
	}
	for _, entry := range allow {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}
