package routes

import (
	"time"

	_ "folksart-be/backend-golang/docs"
	"folksart-be/backend-golang/internal/domain"
	"folksart-be/backend-golang/internal/handlers"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/middleware"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/swagger"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/valyala/fasthttp/fasthttpadaptor"
)

type HandlerContainer struct {
	HealthHandler       *handlers.HealthHandler
	AuthV1Handler       *handlers.AuthV1Handler
	IntrospectHandler   *handlers.IntrospectHandler
	SSOHandler          *handlers.SSOHandler
	TenantHandler       *handlers.TenantHandler
	UserHandler         *handlers.UserHandler
	AuditHandler        *handlers.AuditHandler
	AuthHandler         *handlers.AuthHandler
	RoleHandler         *handlers.RoleHandler
	ARHandler           *handlers.AccessRequestHandler
	KYCHandler          *handlers.KYCHandler
	PolicyHandler       *handlers.PolicyHandler
	NotificationHandler *handlers.NotificationHandler
	ReportHandler       *handlers.ReportHandler

	SessionStore   domain.SessionStore
	RateLimiter    domain.RateLimiter
	OpaqueMgr      *security.OpaqueTokenManager
	AuthZEvaluator domain.AuthZEvaluator
}

func RegisterHandlers(app *fiber.App, hc HandlerContainer) {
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
		auth.Post("/password/reset", hc.AuthV1Handler.ResetPassword)

		if hc.SSOHandler != nil {
			auth.Get("/sso/:provider/authorize", hc.SSOHandler.Authorize)
			auth.Post("/sso/:provider/callback", hc.SSOHandler.Callback)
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
		authProtected.Post("/contact/change/request",
			middleware.RedisRateLimit(hc.RateLimiter, "contact_change", 3, 1*time.Hour, true, middleware.ActorOrIPKey),
			hc.AuthV1Handler.RequestContactChange)
		authProtected.Post("/contact/change/verify", hc.AuthV1Handler.VerifyContactChange)

		if hc.IntrospectHandler != nil {
			sc := api.Group("/internal/service-clients", strictAuth)
			manage := middleware.RequirePermission(hc.AuthZEvaluator, "iam:service_client:manage")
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
			platform := middleware.RequirePlatformPermission(hc.AuthZEvaluator, "tenant:killswitch:execute")
			tenantAdmin := middleware.RequirePermission(hc.AuthZEvaluator, "tenant:policy:manage")
			tenants.Post("/", platform, hc.TenantHandler.Create)
			tenants.Get("/", platform, hc.TenantHandler.List)
			tenants.Get("/:tid", tenantAdmin, hc.TenantHandler.Get)
			tenants.Patch("/:tid", tenantAdmin, hc.TenantHandler.Update)
			tenants.Put("/:tid/security-policy", tenantAdmin, hc.TenantHandler.UpdateSecurityPolicy)
			tenants.Put("/:tid/idp-configs", tenantAdmin, hc.TenantHandler.UpsertOIDCProvider)
			tenants.Delete("/:tid", platform, middleware.RequireStepUpMFA(5*time.Minute), hc.TenantHandler.Delete)
		}
	} else if hc.AuthHandler != nil {
		auth := api.Group("/auth")
		auth.Post("/login", hc.AuthHandler.Login)
		auth.Post("/register", hc.AuthHandler.RegisterCustomer)
	}

	// Governance & Directory Routes (OpaqueAuth when SessionStore configured, JWT fallback for unit harnesses)
	var protected fiber.Router
	if hc.SessionStore != nil && hc.OpaqueMgr != nil {
		protected = api.Group("", middleware.OpaqueAuth(hc.SessionStore, hc.OpaqueMgr, false))
	} else {
		protected = api.Group("", middleware.JWTAuth())
	}

	userLimiter := limiter.New(limiter.Config{Max: 100, Expiration: 1 * time.Hour})
	if hc.UserHandler != nil {
		users := protected.Group("/users", userLimiter)
		users.Get("/", hc.UserHandler.ListUsers)
		users.Post("/", hc.UserHandler.EnrollUser)
		users.Patch("/:id", hc.UserHandler.UpdateUser)
		users.Delete("/:id", hc.UserHandler.DeleteUser)
		if hc.KYCHandler != nil {
			users.Get("/:id/kyc", hc.KYCHandler.Status)
			users.Post("/:id/kyc", hc.KYCHandler.Submit)
			users.Patch("/:id/kyc", hc.KYCHandler.Review)
		}
	}

	if hc.RoleHandler != nil {
		roles := protected.Group("/roles")
		if hc.AuthZEvaluator != nil {
			permRead := middleware.RequirePermission(hc.AuthZEvaluator, "rbac:role:read")
			permManage := middleware.RequirePermission(hc.AuthZEvaluator, "rbac:role:manage")
			permAssign := middleware.RequirePermission(hc.AuthZEvaluator, "rbac:role:assign")
			roles.Get("/", permRead, hc.RoleHandler.ListRoles)
			roles.Get("/:id", permRead, hc.RoleHandler.GetRole)
			roles.Post("/", permManage, hc.RoleHandler.CreateRole)
			roles.Patch("/:id", permManage, hc.RoleHandler.UpdateRole)
			roles.Delete("/:id", permManage, hc.RoleHandler.DeleteRole)
			roles.Post("/assign/:id", permAssign, hc.RoleHandler.AssignUserRole)
			protected.Get("/permissions", permRead, hc.RoleHandler.ListPermissions)
		} else {
			roles.Get("/", hc.RoleHandler.ListRoles)
			roles.Get("/:id", hc.RoleHandler.GetRole)
			roles.Post("/", hc.RoleHandler.CreateRole)
			roles.Patch("/:id", hc.RoleHandler.UpdateRole)
			roles.Delete("/:id", hc.RoleHandler.DeleteRole)
			roles.Post("/assign/:id", hc.RoleHandler.AssignUserRole)
			protected.Get("/permissions", hc.RoleHandler.ListPermissions)
		}
	}

	if hc.ARHandler != nil {
		ar := protected.Group("/access-requests")
		ar.Get("/", hc.ARHandler.List)
		ar.Post("/", hc.ARHandler.Submit)
		ar.Post("/:id/approve", hc.ARHandler.Approve)
		ar.Post("/:id/reject", hc.ARHandler.Reject)
	}

	if hc.PolicyHandler != nil {
		policies := protected.Group("/policies")
		policies.Get("/", hc.PolicyHandler.List)
		policies.Post("/", hc.PolicyHandler.Create)
		policies.Patch("/:id", hc.PolicyHandler.Update)
		policies.Delete("/:id", hc.PolicyHandler.Delete)
		policies.Post("/evaluate", hc.PolicyHandler.Evaluate)
	}

	if hc.AuditHandler != nil {
		audit := protected.Group("/audit-logs")
		audit.Get("/", hc.AuditHandler.ListAuditLogs)
		audit.Post("/", hc.AuditHandler.CreateLog)
		audit.Post("/sign", hc.AuditHandler.SignLogs)
	}

	if hc.NotificationHandler != nil {
		protected.Get("/notification-rules", hc.NotificationHandler.ListRules)
		protected.Post("/notification-rules", hc.NotificationHandler.CreateRule)
		protected.Get("/notifications", hc.NotificationHandler.ListNotifications)
	}

	if hc.ReportHandler != nil {
		reports := protected.Group("/reports")
		reports.Get("/access-summary", hc.ReportHandler.AccessSummary)
		reports.Get("/risk-score-trend", hc.ReportHandler.RiskTrend)
	}

	app.Static("/docs", "./backend-golang/docs")
}
