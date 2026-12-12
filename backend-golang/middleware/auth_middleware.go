package middleware

import (
	"net/http"
	"strings"
	"time"

	"folksart-be/backend-golang/errs"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/ctxutil"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/security"
	"github.com/gofiber/fiber/v2"
)

// OpaqueAuth authenticates incoming Bearer Opaque Tokens (fat_v1_* or fat_v1_lim_*)
// against Redis Session & Control Store (noeviction). Fails closed (503) on store failure (DEG-01).
func OpaqueAuth(store domain.SessionStore, opaqueMgr *security.OpaqueTokenManager, allowLimited bool) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if store == nil || opaqueMgr == nil {
			return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
		}

		rawToken, ok := extractBearer(c.Get("Authorization"))
		if !ok {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}

		isLimited := security.IsLimitedRevokeToken(rawToken)
		if isLimited && !allowLimited {
			return httputil.WriteErrorResponse(c, errs.ErrForbidden)
		}

		var rec *domain.SessionCacheRecord
		for _, h := range opaqueMgr.CandidateHashes(rawToken) {
			got, err := store.GetAccessSession(c.UserContext(), h)
			if err != nil {
				return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
			}
			if got != nil {
				rec = got
				break
			}
		}

		if rec == nil || rec.ExpiresAt.Before(time.Now().UTC()) {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}
		if rec.IsLimitedRevoke && !allowLimited {
			return httputil.WriteErrorResponse(c, errs.ErrForbidden)
		}

		if _, revoked, err := store.GetTenantRevoked(c.UserContext(), rec.TenantID); err != nil {
			return httputil.WriteErrorResponse(c, errs.ErrServiceUnavailable)
		} else if revoked {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}

		actor := ctxutil.ActorContext{
			SessionID:        rec.SessionID,
			SessionCreatedAt: rec.SessionCreatedAt,
			UserID:           rec.UserID,
			TenantID:         rec.TenantID,
			ActorType:        rec.ActorType,
			DeviceID:         rec.DeviceID,
			KYCStatus:        rec.KYCStatus,
			RiskScore:        rec.RiskScore,
			AuthVersion:      rec.AuthVersion,
			MFAVerifiedAt:    rec.MFAVerifiedAt,
			CoolingOffUntil:  rec.CoolingOffUntil,
			Scopes:           rec.Scopes,
			IsLimitedToken:   rec.IsLimitedRevoke,
		}
		c.SetUserContext(ctxutil.WithActor(c.UserContext(), actor))
		c.Locals("userId", rec.UserID)
		c.Locals("tenantId", rec.TenantID)
		c.Locals("sessionId", rec.SessionID)
		c.Locals("actorType", rec.ActorType)
		c.Locals("kycStatus", rec.KYCStatus)
		c.Locals("isLimitedToken", rec.IsLimitedRevoke)

		return c.Next()
	}
}

// RequirePermission enforces multi-tenant RBAC + tenant-isolation checks (SEC-04).
func RequirePermission(evaluator domain.AuthZEvaluator, perm string) fiber.Handler {
	return requirePermission(evaluator, []string{perm}, true, false)
}

// RequireAnyPermission enforces multi-tenant RBAC + tenant-isolation checks, allowing access
// when the caller holds at least one of the listed permissions.
func RequireAnyPermission(evaluator domain.AuthZEvaluator, perms ...string) fiber.Handler {
	return requirePermission(evaluator, perms, true, false)
}

// RequirePlatformPermission checks the permission within the caller's own tenant but does not
// force :tid to equal the caller's tenant (for platform super-admin operations across tenants).
func RequirePlatformPermission(evaluator domain.AuthZEvaluator, perm string) fiber.Handler {
	return requirePermission(evaluator, []string{perm}, false, false)
}

// RequireSensitivePermission bypasses distributed cache and checks MySQL Primary authoritatively,
// stamping confirmed versions onto ActorContext and failing closed (503) if Primary is unavailable.
func RequireSensitivePermission(evaluator domain.AuthZEvaluator, perm string) fiber.Handler {
	return requirePermission(evaluator, []string{perm}, true, true)
}

// RequireSensitivePlatformPermission enforces authoritative MySQL Primary checks without :tid equality.
func RequireSensitivePlatformPermission(evaluator domain.AuthZEvaluator, perm string) fiber.Handler {
	return requirePermission(evaluator, []string{perm}, false, true)
}

func requirePermission(evaluator domain.AuthZEvaluator, perms []string, enforceTenantParam, authoritative bool) fiber.Handler {
	return func(c *fiber.Ctx) error {
		actor, ok := ctxutil.GetActor(c.UserContext())
		if !ok || actor.UserID == "" {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}
		if actor.IsLimitedToken {
			return httputil.WriteErrorResponse(c, errs.ErrForbidden)
		}

		if targetTID := c.Params("tid"); enforceTenantParam && targetTID != "" && targetTID != actor.TenantID {
			return httputil.WriteErrorResponse(c, errs.ErrForbidden)
		}

		if evaluator == nil || len(perms) == 0 {
			return httputil.WriteErrorResponse(c, errs.ErrForbidden)
		}
		for _, perm := range perms {
			req := domain.AuthZRequest{
				TenantID:      actor.TenantID,
				UserID:        actor.UserID,
				ActorType:     actor.ActorType,
				Action:        perm,
				Authoritative: authoritative,
			}
			var allowed bool
			var err error
			if authoritative {
				if authEval, ok := evaluator.(domain.AuthoritativeAuthZEvaluator); ok {
					var tVer, mVer int64
					allowed, tVer, mVer, err = authEval.CheckPermissionAuthoritative(c.UserContext(), req)
					if err == nil && allowed {
						actor.AuthZTenantVersion = tVer
						actor.AuthZMemberVersion = mVer
						c.SetUserContext(ctxutil.WithActor(c.UserContext(), actor))
					}
				} else {
					allowed, err = evaluator.CheckPermission(c.UserContext(), req)
				}
			} else {
				allowed, err = evaluator.CheckPermission(c.UserContext(), req)
			}
			if err != nil {
				return httputil.WriteErrorResponse(c, err)
			}
			if allowed {
				return c.Next()
			}
		}
		return httputil.WriteErrorResponse(c, errs.ErrForbidden)
	}
}

// RequireStepUpMFA blocks privileged/sensitive actions unless MFA was verified within maxAge.
func RequireStepUpMFA(maxAge time.Duration) fiber.Handler {
	return func(c *fiber.Ctx) error {
		actor, ok := ctxutil.GetActor(c.UserContext())
		if !ok {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}
		if actor.MFAVerifiedAt == nil || (maxAge > 0 && time.Since(*actor.MFAVerifiedAt) > maxAge) {
			return httputil.WriteErrorResponse(c, errs.ErrStepUpMFARequired)
		}
		return c.Next()
	}
}

// DenyDuringCoolingOff rejects high-risk mutations while the 24h post-contact-change cooling-off is active (SEC-06).
func DenyDuringCoolingOff() fiber.Handler {
	return func(c *fiber.Ctx) error {
		actor, ok := ctxutil.GetActor(c.UserContext())
		if !ok {
			return httputil.WriteErrorResponse(c, errs.ErrUnauthorized)
		}
		if actor.CoolingOffUntil != nil && actor.CoolingOffUntil.After(time.Now().UTC()) {
			return httputil.WriteErrorResponse(c, errs.ErrCoolingOffActive)
		}
		return c.Next()
	}
}

func extractBearer(authHeader string) (string, bool) {
	if authHeader == "" {
		return "", false
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", false
	}
	return strings.TrimSpace(parts[1]), true
}

// JWTAuth middleware verifies the Bearer JWT token in the Authorization header (legacy compatibility).
func JWTAuth() fiber.Handler {
	return func(c *fiber.Ctx) error {
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return c.Status(http.StatusUnauthorized).JSON(httputil.Response{
				Code:    errs.CodeUnauthorized,
				Message: "Unauthorized: missing Authorization header",
			})
		}

		raw, ok := extractBearer(authHeader)
		if !ok {
			return c.Status(http.StatusUnauthorized).JSON(httputil.Response{
				Code:    errs.CodeUnauthorized,
				Message: "Unauthorized: invalid Authorization format, expected 'Bearer <token>'",
			})
		}

		claims, err := security.ValidateToken(raw)
		if err != nil {
			return c.Status(http.StatusUnauthorized).JSON(httputil.Response{
				Code:    errs.CodeUnauthorized,
				Message: "Unauthorized: " + err.Error(),
			})
		}

		c.Locals("userId", claims.UserID)
		c.Locals("role", claims.Role)
		c.Locals("kycStatus", claims.KYCStatus)

		return c.Next()
	}
}

// RBAC middleware enforces Role-Based Access Control for specified roles (legacy compatibility).
func RBAC(allowedRoles ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		userRole, ok := c.Locals("role").(string)
		if !ok {
			return c.Status(http.StatusForbidden).JSON(httputil.Response{
				Code:    errs.CodeForbidden,
				Message: "Forbidden: role not defined in request context",
			})
		}

		for _, role := range allowedRoles {
			if userRole == role {
				return c.Next()
			}
		}

		return c.Status(http.StatusForbidden).JSON(httputil.Response{
			Code:    errs.CodeForbidden,
			Message: "Forbidden: insufficient permissions for role '" + userRole + "'",
		})
	}
}
