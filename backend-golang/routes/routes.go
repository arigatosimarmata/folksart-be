package routes

import (
	"time"

	_ "folksart-be/backend-golang/docs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/handlers"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/middleware"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/swagger"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/valyala/fasthttp/fasthttpadaptor"
)

type HandlerContainer struct {
	HealthHandler          *handlers.HealthHandler
	AuthV1Handler          *handlers.AuthV1Handler
	IntrospectHandler      *handlers.IntrospectHandler
	SSOHandler             *handlers.SSOHandler
	TenantHandler          *handlers.TenantHandler
	UserHandler            *handlers.UserHandler
	AuditHandler           *handlers.AuditHandler
	AuthHandler            *handlers.AuthHandler
	RoleHandler            *handlers.RoleHandler
	ARHandler              *handlers.AccessRequestHandler
	KYCHandler             *handlers.KYCHandler
	PolicyHandler          *handlers.PolicyHandler
	NotificationHandler    *handlers.NotificationHandler
	ReportHandler          *handlers.ReportHandler
	AccountHandler         *handlers.AccountHandler
	SCIMHandler            *handlers.SCIMHandler
	SoDHandler             *handlers.SoDHandler
	AccessReviewHandler    *handlers.AccessReviewHandler
	SupportRecoveryHandler *handlers.SupportRecoveryHandler

	EnableLegacyRoutes bool
	SessionStore       domain.SessionStore
	RateLimiter        domain.RateLimiter
	IdemRepo           domain.IdempotencyRepository
	OpaqueMgr          *security.OpaqueTokenManager
	AuthZEvaluator     domain.AuthZEvaluator
}

func RegisterHandlers(app *fiber.App, hc HandlerContainer) {
	idem := middleware.Idempotency(hc.IdemRepo, 30*time.Second)
	// Root Kubernetes Probes & Prometheus Metrics
	if hc.HealthHandler != nil {
		app.Get("/health/live", hc.HealthHandler.Live)
		app.Get("/health/ready", hc.HealthHandler.Ready)
	}
	app.Get("/metrics", func(c *fiber.Ctx) error {
		fasthttpadaptor.NewFastHTTPHandler(promhttp.Handler())(c.Context())
		return nil
	})

	app.Get("/swagger/*", swagger.HandlerDefault)
	api := app.Group("/api/v1")

	if hc.HealthHandler != nil {
		api.Get("/health/live", hc.HealthHandler.Live)
		api.Get("/health/ready", hc.HealthHandler.Ready)
	}

	// Internal Phantom Token & Service-to-Service Endpoints (ADR-005)
	if hc.IntrospectHandler != nil {
		internalPub := api.Group("/internal")
		internalPub.Post("/introspect", hc.IntrospectHandler.Introspect)
		internalPub.Get("/.well-known/jwks.json", hc.IntrospectHandler.JWKS)
	}

	// Fase 1 CIAM & Workforce OIDC Routes (Opaque Token + Redis Sliding-Window Rate Limit)
	if hc.AuthV1Handler != nil {
		auth := api.Group("/auth")
		auth.Post("/register",
			middleware.RedisRateLimit(hc.RateLimiter, "register", 5, 15*time.Minute, true, nil),
			hc.AuthV1Handler.Register)
		auth.Post("/register/verify",
			middleware.RedisRateLimit(hc.RateLimiter, "register_verify", 5, 15*time.Minute, true, nil),
			hc.AuthV1Handler.VerifyRegistration)
		auth.Post("/login",
			middleware.RedisRateLimit(hc.RateLimiter, "login", 10, 1*time.Minute, true, nil),
			hc.AuthV1Handler.Login)
		auth.Post("/refresh", hc.AuthV1Handler.Refresh)
		auth.Post("/password/forgot",
			middleware.RedisRateLimit(hc.RateLimiter, "pwd_forgot", 5, 15*time.Minute, true, nil),
			hc.AuthV1Handler.ForgotPassword)
		auth.Post("/password/reset",
			middleware.RedisRateLimit(hc.RateLimiter, "pwd_reset_verify", 10, 15*time.Minute, true, nil),
			hc.AuthV1Handler.ResetPassword)

		if hc.SSOHandler != nil {
			auth.Get("/sso/:provider/authorize", hc.SSOHandler.Authorize)
			auth.Post("/sso/:provider/callback", hc.SSOHandler.Callback)
			auth.Get("/sso/:provider/saml/metadata", hc.SSOHandler.SAMLMetadata)
		}

		// Session listing/revocation accepts either full fat_v1_ or 409 limited_action_token (fat_v1_lim_)
		sessionAuth := middleware.OpaqueAuth(hc.SessionStore, hc.OpaqueMgr, true)
		api.Get("/sessions", sessionAuth, hc.AuthV1Handler.Sessions)
		api.Delete("/sessions/:session_id", sessionAuth, hc.AuthV1Handler.RevokeSession)

		// Strict Opaque Auth (blocks limited_action_token per SEC-03)
		strictAuth := middleware.OpaqueAuth(hc.SessionStore, hc.OpaqueMgr, false)
		authProtected := auth.Group("", strictAuth)
		authProtected.Post("/logout", hc.AuthV1Handler.Logout)
		authProtected.Get("/me", hc.AuthV1Handler.Me)
		authProtected.Post("/password/change",
			middleware.RedisRateLimit(hc.RateLimiter, "pwd_change", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
			middleware.DenyDuringCoolingOff(),
			hc.AuthV1Handler.ChangePassword)
		authProtected.Post("/mfa/enroll",
			middleware.RedisRateLimit(hc.RateLimiter, "mfa", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
			middleware.DenyDuringCoolingOff(),
			hc.AuthV1Handler.EnrollTOTP)
		authProtected.Post("/mfa/verify",
			middleware.RedisRateLimit(hc.RateLimiter, "mfa", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.VerifyTOTP)
		authProtected.Get("/mfa/methods", hc.AuthV1Handler.MFAMethods)
		authProtected.Post("/mfa/recovery-codes",
			middleware.DenyDuringCoolingOff(),
			middleware.RequireStepUpMFA(5*time.Minute),
			middleware.RedisRateLimit(hc.RateLimiter, "mfa_recovery_codes", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.GenerateRecoveryCodes)
		authProtected.Post("/mfa/webauthn/register/begin",
			middleware.DenyDuringCoolingOff(),
			middleware.RequireStepUpMFA(5*time.Minute),
			middleware.RedisRateLimit(hc.RateLimiter, "webauthn_register", 10, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.BeginWebAuthnRegister)
		authProtected.Post("/mfa/webauthn/register/finish",
			middleware.DenyDuringCoolingOff(),
			middleware.RequireStepUpMFA(5*time.Minute),
			middleware.RedisRateLimit(hc.RateLimiter, "webauthn_register", 10, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.FinishWebAuthnRegister)
		authProtected.Delete("/mfa/webauthn/:id",
			middleware.RequireStepUpMFA(5*time.Minute),
			middleware.RedisRateLimit(hc.RateLimiter, "webauthn_remove", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.DeleteWebAuthn)
		authProtected.Post("/mfa/webauthn/authenticate/begin",
			middleware.RedisRateLimit(hc.RateLimiter, "webauthn_assert", 10, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.BeginWebAuthnAuth)
		authProtected.Post("/mfa/webauthn/authenticate/finish",
			middleware.RedisRateLimit(hc.RateLimiter, "webauthn_assert", 10, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.FinishWebAuthnAuth)
		authProtected.Post("/contact/change/request",
			middleware.RedisRateLimit(hc.RateLimiter, "contact_change", 3, 1*time.Hour, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.RequestContactChange)
		authProtected.Post("/contact/change/verify",
			middleware.RedisRateLimit(hc.RateLimiter, "contact_verify", 10, 15*time.Minute, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.VerifyContactChange)

		if hc.IntrospectHandler != nil {
			sc := api.Group("/internal/service-clients", strictAuth)
			manage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "iam:service_client:manage")
			read := middleware.RequirePermission(hc.AuthZEvaluator, "iam:service_client:read")
			sc.Post("/", manage, hc.IntrospectHandler.CreateServiceClient)
			sc.Get("/", read, hc.IntrospectHandler.ListServiceClients)
			sc.Get("/:client_id", read, hc.IntrospectHandler.GetServiceClient)
			sc.Patch("/:client_id", manage, hc.IntrospectHandler.UpdateServiceClient)
			sc.Post("/:client_id/rotate-secret", manage, hc.IntrospectHandler.RotateSecret)
			sc.Post("/:client_id/revoke", manage, hc.IntrospectHandler.Revoke)
			sc.Delete("/:client_id", manage, hc.IntrospectHandler.DeleteServiceClient)
		}

		if hc.TenantHandler != nil {
			tenants := api.Group("/tenants", strictAuth)
			platform := middleware.RequireSensitivePlatformPermission(hc.AuthZEvaluator, "tenant:killswitch:execute")
			tenantAdmin := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "tenant:policy:manage")
			tenants.Post("/", platform, idem, hc.TenantHandler.Create)
			tenants.Get("/", middleware.RequirePlatformPermission(hc.AuthZEvaluator, "tenant:killswitch:execute"), hc.TenantHandler.List)
			tenants.Get("/:tid", middleware.RequirePermission(hc.AuthZEvaluator, "tenant:policy:manage"), hc.TenantHandler.Get)
			tenants.Patch("/:tid", tenantAdmin, hc.TenantHandler.Update)
			tenants.Put("/:tid/security-policy", tenantAdmin, hc.TenantHandler.UpdateSecurityPolicy)
			tenants.Put("/:tid/idp-configs", tenantAdmin, hc.TenantHandler.UpsertOIDCProvider)
			tenants.Put("/:tid/scim-config", tenantAdmin, hc.TenantHandler.UpsertSCIMConfig)
			tenants.Get("/:tid/kill-switch", platform, hc.TenantHandler.ListKillSwitch)
			if hc.RateLimiter != nil {
				ksLimiter := middleware.RedisRateLimit(hc.RateLimiter, "tenant_killswitch", 5, time.Minute, true, middleware.ActorOrIPKey)
				tenants.Post("/:tid/kill-switch", platform, ksLimiter, middleware.RequireStepUpMFA(5*time.Minute), hc.TenantHandler.KillSwitch)
			} else {
				tenants.Post("/:tid/kill-switch", platform, middleware.RequireStepUpMFA(5*time.Minute), hc.TenantHandler.KillSwitch)
			}
			tenants.Delete("/:tid", platform, middleware.RequireStepUpMFA(5*time.Minute), hc.TenantHandler.Delete)
		}
	} else if hc.EnableLegacyRoutes && hc.AuthHandler != nil {
		auth := api.Group("/auth")
		auth.Post("/login", hc.AuthHandler.Login)
		auth.Post("/register", hc.AuthHandler.RegisterCustomer)
	}

	// Public signed-token / HMAC-authenticated endpoints (registered before api-level OpaqueAuth group)
	if hc.KYCHandler != nil {
		api.Put("/kyc/quarantine-upload/:token", hc.KYCHandler.QuarantineUpload)
		api.Get("/documents/:doc_id/content", hc.KYCHandler.DocumentDownloadContent)
	}
	if hc.AccountHandler != nil {
		api.Post("/webhooks/arthapay", hc.AccountHandler.ArthaPayWebhook)
	}

	// Governance & Directory Routes (OpaqueAuth when SessionStore configured, JWT fallback for unit harnesses)
	var protected fiber.Router
	if hc.SessionStore != nil && hc.OpaqueMgr != nil {
		protected = api.Group("", middleware.OpaqueAuth(hc.SessionStore, hc.OpaqueMgr, false))
	} else {
		protected = api.Group("", middleware.JWTAuth())
	}

	if hc.RoleHandler != nil {
		roles := protected.Group("/roles")
		if hc.AuthZEvaluator != nil {
			permRead := middleware.RequirePermission(hc.AuthZEvaluator, "rbac:role:read")
			permManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "rbac:role:manage")
			permAssign := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "rbac:role:assign")
			roles.Get("/", permRead, hc.RoleHandler.ListRoles)
			roles.Get("/:id", permRead, hc.RoleHandler.GetRole)
			roles.Post("/", permManage, idem, hc.RoleHandler.CreateRole)
			roles.Patch("/:id", permManage, hc.RoleHandler.UpdateRole)
			roles.Delete("/:id", permManage, hc.RoleHandler.DeleteRole)
			roles.Post("/assign/:id", permAssign, hc.RoleHandler.AssignUserRole)
			protected.Get("/permissions", permRead, hc.RoleHandler.ListPermissions)
		} else {
			roles.Get("/", hc.RoleHandler.ListRoles)
			roles.Get("/:id", hc.RoleHandler.GetRole)
			roles.Post("/", idem, hc.RoleHandler.CreateRole)
			roles.Patch("/:id", hc.RoleHandler.UpdateRole)
			roles.Delete("/:id", hc.RoleHandler.DeleteRole)
			roles.Post("/assign/:id", hc.RoleHandler.AssignUserRole)
			protected.Get("/permissions", hc.RoleHandler.ListPermissions)
		}
	}

	if hc.PolicyHandler != nil {
		policies := protected.Group("/policies")
		if hc.AuthZEvaluator != nil {
			polRead := middleware.RequirePermission(hc.AuthZEvaluator, "authz:policy:read")
			polManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "authz:policy:manage")
			policies.Get("/", polRead, hc.PolicyHandler.List)
			policies.Post("/", polManage, idem, hc.PolicyHandler.Create)
			policies.Patch("/:id", polManage, hc.PolicyHandler.Update)
			policies.Delete("/:id", polManage, hc.PolicyHandler.Delete)
			policies.Post("/evaluate", polRead, hc.PolicyHandler.Evaluate)
			policies.Post("/:id/validate", polRead, hc.PolicyHandler.Validate)
		} else {
			policies.Get("/", hc.PolicyHandler.List)
			policies.Post("/", idem, hc.PolicyHandler.Create)
			policies.Patch("/:id", hc.PolicyHandler.Update)
			policies.Delete("/:id", hc.PolicyHandler.Delete)
			policies.Post("/evaluate", hc.PolicyHandler.Evaluate)
			policies.Post("/:id/validate", hc.PolicyHandler.Validate)
		}
	}

	if hc.KYCHandler != nil {
		protected.Get("/users/:id/kyc", hc.KYCHandler.Status)
		protected.Put("/users/:id/kyc/profile", hc.KYCHandler.UpsertIdentity)
		protected.Post("/users/:id/kyc", hc.KYCHandler.Submit)
		protected.Post("/users/:id/kyc/upload-url", hc.KYCHandler.UploadToken)
		if hc.AuthZEvaluator != nil {
			protected.Get("/kyc/verifications", middleware.RequirePermission(hc.AuthZEvaluator, "kyc:verification:read"), hc.KYCHandler.ListVerifications)
			protected.Patch("/users/:id/kyc", middleware.RequireSensitivePermission(hc.AuthZEvaluator, "kyc:verification:decide_l1"), hc.KYCHandler.Review)
			protected.Post("/users/:id/kyc/escalate", middleware.RequireSensitivePermission(hc.AuthZEvaluator, "kyc:verification:decide_l1"), hc.KYCHandler.EscalateHighRisk)
			protected.Post("/users/:id/kyc/check", middleware.RequireSensitivePermission(hc.AuthZEvaluator, "kyc:verification:decide_checker"), hc.KYCHandler.CheckHighRisk)
			protected.Get("/documents/:doc_id", middleware.RequirePermission(hc.AuthZEvaluator, "kyc:document:download"), hc.KYCHandler.DocumentDownloadURL)
		} else {
			protected.Get("/kyc/verifications", hc.KYCHandler.ListVerifications)
			protected.Patch("/users/:id/kyc", hc.KYCHandler.Review)
			protected.Post("/users/:id/kyc/escalate", hc.KYCHandler.EscalateHighRisk)
			protected.Post("/users/:id/kyc/check", hc.KYCHandler.CheckHighRisk)
			protected.Get("/documents/:doc_id", hc.KYCHandler.DocumentDownloadURL)
		}
	}

	if hc.AccountHandler != nil {
		acct := protected.Group("/account")
		acct.Get("/closure-eligibility", hc.AccountHandler.ClosureEligibility)
		if hc.RateLimiter != nil {
			acct.Post("/close",
				middleware.RedisRateLimit(hc.RateLimiter, "account_close", 5, 15*time.Minute, true, middleware.ActorOrIPKey),
				middleware.DenyDuringCoolingOff(),
				middleware.RequireStepUpMFA(5*time.Minute),
				idem,
				hc.AccountHandler.CloseAccount)
		} else {
			acct.Post("/close",
				middleware.DenyDuringCoolingOff(),
				middleware.RequireStepUpMFA(5*time.Minute),
				idem,
				hc.AccountHandler.CloseAccount)
		}
	}

	if hc.ARHandler != nil {
		ar := protected.Group("/access-requests")
		ar.Get("/", hc.ARHandler.List)
		ar.Post("/", hc.ARHandler.Submit)
		ar.Patch("/:id/delegate", hc.ARHandler.Delegate)
		if hc.RateLimiter != nil {
			arDecisionLimiter := middleware.RedisRateLimit(hc.RateLimiter, "jit_approve", 30, time.Minute, true, middleware.ActorOrIPKey)
			ar.Post("/:id/approve", arDecisionLimiter, hc.ARHandler.Approve)
			ar.Post("/:id/reject", arDecisionLimiter, hc.ARHandler.Reject)
		} else {
			ar.Post("/:id/approve", hc.ARHandler.Approve)
			ar.Post("/:id/reject", hc.ARHandler.Reject)
		}
	}

	if hc.SoDHandler != nil {
		sod := protected.Group("/sod-rules")
		if hc.AuthZEvaluator != nil {
			sodRead := middleware.RequirePermission(hc.AuthZEvaluator, "rbac:role:read")
			sodManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "rbac:sod:manage")
			sod.Get("/", sodRead, hc.SoDHandler.List)
			sod.Post("/", sodManage, idem, hc.SoDHandler.Create)
			sod.Patch("/:id", sodManage, hc.SoDHandler.Update)
			sod.Delete("/:id", sodManage, hc.SoDHandler.Delete)
		} else {
			sod.Get("/", hc.SoDHandler.List)
			sod.Post("/", idem, hc.SoDHandler.Create)
			sod.Patch("/:id", hc.SoDHandler.Update)
			sod.Delete("/:id", hc.SoDHandler.Delete)
		}
	}

	if hc.AccessReviewHandler != nil {
		reviews := protected.Group("/access-reviews")
		if hc.AuthZEvaluator != nil {
			revList := middleware.RequireAnyPermission(hc.AuthZEvaluator, "iga:review:manage", "iga:review:certify")
			revManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "iga:review:manage")
			revCertify := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "iga:review:certify")
			reviews.Get("/", revList, hc.AccessReviewHandler.List)
			reviews.Post("/", revManage, idem, hc.AccessReviewHandler.Create)
			reviews.Post("/:id/certify", revCertify, hc.AccessReviewHandler.Certify)
		} else {
			reviews.Get("/", hc.AccessReviewHandler.List)
			reviews.Post("/", idem, hc.AccessReviewHandler.Create)
			reviews.Post("/:id/certify", hc.AccessReviewHandler.Certify)
		}
	}

	if hc.SupportRecoveryHandler != nil {
		sup := protected.Group("/support/recovery-requests")
		if hc.AuthZEvaluator != nil {
			supList := middleware.RequireAnyPermission(hc.AuthZEvaluator, "support:recovery:initiate", "support:recovery:approve")
			supInit := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "support:recovery:initiate")
			supApprove := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "support:recovery:approve")
			sup.Get("/", supList, hc.SupportRecoveryHandler.List)
			sup.Post("/", supInit, idem, hc.SupportRecoveryHandler.Initiate)
			if hc.RateLimiter != nil {
				supLim := middleware.RedisRateLimit(hc.RateLimiter, "support_recovery", 5, time.Minute, true, middleware.ActorOrIPKey)
				sup.Post("/:id/approve", supApprove, supLim, middleware.RequireStepUpMFA(5*time.Minute), hc.SupportRecoveryHandler.Approve)
			} else {
				sup.Post("/:id/approve", supApprove, middleware.RequireStepUpMFA(5*time.Minute), hc.SupportRecoveryHandler.Approve)
			}
			sup.Post("/:id/reject", supApprove, hc.SupportRecoveryHandler.Reject)
		} else {
			sup.Get("/", hc.SupportRecoveryHandler.List)
			sup.Post("/", idem, hc.SupportRecoveryHandler.Initiate)
			sup.Post("/:id/approve", middleware.RequireStepUpMFA(5*time.Minute), hc.SupportRecoveryHandler.Approve)
			sup.Post("/:id/reject", hc.SupportRecoveryHandler.Reject)
		}
	}

	if hc.SCIMHandler != nil {
		scim := app.Group("/scim/v2")
		scim.Get("/Users", hc.SCIMHandler.ListUsers)
		scim.Get("/Users/:id", hc.SCIMHandler.GetUser)
		scim.Post("/Users", hc.SCIMHandler.CreateUser)
		scim.Put("/Users/:id", hc.SCIMHandler.UpdateUser)
		scim.Patch("/Users/:id", hc.SCIMHandler.PatchUser)
	}

	if hc.UserHandler != nil {
		users := protected.Group("/users")
		if hc.AuthZEvaluator != nil {
			memberRead := middleware.RequirePermission(hc.AuthZEvaluator, "iam:member:read")
			memberManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "iam:member:manage")
			users.Get("/", memberRead, hc.UserHandler.ListUsers)
			users.Get("/:id", memberRead, hc.UserHandler.GetUser)
			users.Post("/", memberManage, idem, hc.UserHandler.EnrollUser)
			users.Patch("/:id", memberManage, hc.UserHandler.UpdateUser)
			users.Delete("/:id", memberManage, hc.UserHandler.DeleteUser)
		} else {
			users.Get("/", hc.UserHandler.ListUsers)
			users.Get("/:id", hc.UserHandler.GetUser)
			users.Post("/", idem, hc.UserHandler.EnrollUser)
			users.Patch("/:id", hc.UserHandler.UpdateUser)
			users.Delete("/:id", hc.UserHandler.DeleteUser)
		}
	}

	if hc.AuditHandler != nil {
		audit := protected.Group("/audit-logs")
		if hc.AuthZEvaluator != nil {
			auditRead := middleware.RequirePermission(hc.AuthZEvaluator, "audit:log:read")
			audit.Get("/", auditRead, hc.AuditHandler.ListAuditLogs)
			audit.Post("/sign", auditRead, hc.AuditHandler.SignLogs)
		} else {
			audit.Get("/", hc.AuditHandler.ListAuditLogs)
			audit.Post("/sign", hc.AuditHandler.SignLogs)
		}
	}

	if hc.NotificationHandler != nil {
		rules := protected.Group("/notification-rules")
		if hc.AuthZEvaluator != nil {
			policyRead := middleware.RequirePermission(hc.AuthZEvaluator, "tenant:policy:manage")
			policyManage := middleware.RequireSensitivePermission(hc.AuthZEvaluator, "tenant:policy:manage")
			rules.Get("/", policyRead, hc.NotificationHandler.ListRules)
			rules.Post("/", policyManage, hc.NotificationHandler.CreateRule)
		} else {
			rules.Get("/", hc.NotificationHandler.ListRules)
			rules.Post("/", hc.NotificationHandler.CreateRule)
		}
		protected.Get("/notifications", hc.NotificationHandler.ListNotifications)
		protected.Patch("/notifications/:id/read", hc.NotificationHandler.MarkRead)
	}

	if hc.ReportHandler != nil {
		reports := protected.Group("/reports")
		if hc.AuthZEvaluator != nil {
			reportExport := middleware.RequirePermission(hc.AuthZEvaluator, "audit:report:export")
			reports.Get("/access-summary", reportExport, hc.ReportHandler.AccessSummary)
			reports.Get("/risk-score-trend", reportExport, hc.ReportHandler.RiskTrend)
		} else {
			reports.Get("/access-summary", hc.ReportHandler.AccessSummary)
			reports.Get("/risk-score-trend", hc.ReportHandler.RiskTrend)
		}
	}

	app.Static("/docs", "./backend-golang/docs")
}
