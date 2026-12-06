package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/handlers"
	"folksart-be/backend-golang/internal/infra/redis"
	"folksart-be/backend-golang/internal/logger"
	"folksart-be/backend-golang/internal/repositories"
	"folksart-be/backend-golang/internal/security"
	"folksart-be/backend-golang/internal/usecases"
	"folksart-be/backend-golang/middleware"
	"folksart-be/backend-golang/routes"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// Application holds all initialized runtime resources and implements deterministic 7-step shutdown.
type Application struct {
	cfg           config.Config
	logger        *logger.Logger
	primaryDB     *sql.DB
	replicaDB     *sql.DB
	sessRedis     *goredis.Client
	authzRedis    *goredis.Client
	app           *fiber.App
	healthHandler *handlers.HealthHandler
	bgCancel      context.CancelFunc
	bgWG          sync.WaitGroup
}

// New builds the complete dependency graph via Composition Root with fail-fast startup checks.
func New(ctx context.Context, cfg config.Config, appLogger *logger.Logger) (*Application, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("startup config validation: %w", err)
	}

	primaryDB, err := config.OpenDB(ctx, cfg.MySQLPrimary, false)
	if err != nil {
		return nil, fmt.Errorf("connect mysql primary: %w", err)
	}

	var replicaDB *sql.DB
	if cfg.MySQLReplica.Host != "" {
		if rdb, rErr := config.OpenDB(ctx, cfg.MySQLReplica, false); rErr == nil {
			replicaDB = rdb
		} else {
			appLogger.Warn("mysql replica unavailable at boot; controlled fallback to primary enabled", zap.Error(rErr))
		}
	}

	sessRedis := redis.NewSessionClient(cfg.RedisSession)
	pingCtx, cancelPing := context.WithTimeout(ctx, 2*time.Second)
	if err := sessRedis.Ping(pingCtx).Err(); err != nil {
		cancelPing()
		_ = primaryDB.Close()
		if replicaDB != nil {
			_ = replicaDB.Close()
		}
		_ = sessRedis.Close()
		return nil, fmt.Errorf("connect redis session store: %w", err)
	}
	cancelPing()

	authzRedis := redis.NewAuthZClient(cfg.RedisAuthZ)
	if err := authzRedis.Ping(ctx).Err(); err != nil {
		appLogger.Warn("redis authz cache unavailable at boot; Primary-on-Miss active", zap.Error(err))
	}

	kms, err := security.NewLocalKMS(cfg.Security.KMSMasterKey)
	if err != nil {
		return nil, fmt.Errorf("init KMS provider: %w", err)
	}
	phantomMgr, err := security.NewPhantomJWTManager(cfg.Security.PhantomJWTKeyID, cfg.Security.PhantomJWTPrivateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("init Phantom JWT manager: %w", err)
	}
	opaqueMgr := security.NewOpaqueTokenManager(cfg.Security.PepperVersion, cfg.Security.TokenPepperV1, cfg.Security.TokenPepperPrev)
	hasher := security.NewArgon2Hasher(security.Argon2Params{
		MemoryKiB:      cfg.Security.Argon2MemoryKiB,
		Iterations:     cfg.Security.Argon2Iterations,
		Parallelism:    cfg.Security.Argon2Parallelism,
		SaltLength:     16,
		KeyLength:      32,
		MaxConcurrency: cfg.Security.Argon2MaxConcurrency,
	}, func() { middleware.Argon2BulkheadRejectedTotal.Inc() })

	blindKey := []byte(cfg.Security.BlindIndexKey)
	sessionStore := redis.NewSessionStore(sessRedis)
	authzCache := redis.NewAuthZCache(authzRedis)

	// Repositories & Clients
	userRepo := repositories.NewUserRepositoryWithBlindIndex(primaryDB, blindKey)
	tenantRepo := repositories.NewTenantRepository(primaryDB)
	sessionRepo := repositories.NewSessionRepository(primaryDB)
	credRepo := repositories.NewCredentialRepository(primaryDB)
	authZRepo := repositories.NewAuthZRepository(primaryDB)
	outboxRepo := repositories.NewOutboxRepository(primaryDB)
	idemRepo := repositories.NewIdempotencyRepository(primaryDB)
	clientRepo := repositories.NewServiceClientRepository(primaryDB)
	auditRepo := repositories.NewAuditRepository(primaryDB)
	roleRepo := repositories.NewRoleRepository(primaryDB)
	arRepo := repositories.NewAccessRequestRepository(primaryDB)
	policyRepo := repositories.NewPolicyRepository(primaryDB)
	kycRepo := repositories.NewKYCRepository(primaryDB)
	notifRepo := repositories.NewNotificationRepository(primaryDB)
	reportRepo := repositories.NewReportRepository(primaryDB)
	permRepo := repositories.NewPermissionRepository(primaryDB)
	uow := repositories.NewUnitOfWork(primaryDB)

	otpClient := clients.NewFailoverOTPClient(nil, cfg.OTP.PrimaryURL, cfg.OTP.BackupURL, cfg.OTP.APIKey, cfg.OTP.Timeout, cfg.OTP.StubDelivery,
		func(provider, status string) {
			middleware.OTPDeliveryTotal.WithLabelValues(provider, status).Inc()
		})
	if !strings.EqualFold(cfg.Environment, "production") && cfg.OTP.StubDelivery {
		// DEV ONLY: no OTP provider configured, so print the code to the console for local testing.
		otpClient.WithStubSink(func(channel, destination, code, purpose string) {
			appLogger.Warn("DEV-ONLY OTP stub delivery (never enabled in production)",
				zap.String("purpose", purpose), zap.String("channel", channel),
				zap.String("destination", logger.MaskString(destination)), zap.String("otp_code", code))
		})
	}
	oidcClient := clients.NewOIDCClient(nil)
	arthapayClient := clients.NewArthaPayClient(nil, cfg.ArthaPayBaseURL)

	// Usecases
	authZUsecase := usecases.NewAuthZUsecase(authZRepo, sessionStore, authzCache, func(dep, reason string) {
		middleware.AppFallbackTotal.WithLabelValues(dep, reason).Inc()
	})
	authV1Usecase := usecases.NewAuthV1Usecase(usecases.AuthV1Deps{
		SecCfg:         cfg.Security,
		UserRepo:       userRepo,
		TenantRepo:     tenantRepo,
		SessionRepo:    sessionRepo,
		CredRepo:       credRepo,
		AuthZRepo:      authZRepo,
		OutboxRepo:     outboxRepo,
		IdemRepo:       idemRepo,
		UoW:            uow,
		SessionStore:   sessionStore,
		OTPSender:      otpClient,
		Hasher:         hasher,
		OpaqueMgr:      opaqueMgr,
		KMS:            kms,
		BlindIndexKey:  blindKey,
		AuthZEvaluator: authZUsecase,
	})
	introspectUsecase := usecases.NewIntrospectUsecase(
		sessionStore, sessionRepo, userRepo, clientRepo, opaqueMgr, phantomMgr, authZUsecase,
		func() bool { return cfg.RedisWarmupMode },
	)
	ssoUsecase := usecases.NewSSOUsecase(
		cfg.Security, tenantRepo, userRepo, sessionRepo, authZRepo, uow,
		sessionStore, oidcClient, opaqueMgr, kms, blindKey, authZUsecase,
	)
	tenantUsecase := usecases.NewTenantUsecase(tenantRepo, sessionStore, authzCache, cfg.Security.DefaultTenantSlug)

	userUsecase := usecases.NewUserUsecase(userRepo, auditRepo)
	auditUsecase := usecases.NewAuditUsecase(auditRepo)
	legacyAuthUsecase := usecases.NewAuthUsecase(userRepo, sessionRepo, arthapayClient)
	roleUsecase := usecases.NewRoleUsecaseWithInvalidation(roleRepo, permRepo, sessionStore, authzCache)
	arUsecase := usecases.NewAccessRequestUsecase(arRepo, roleRepo, uow)
	kycUsecase := usecases.NewKYCUsecase(kycRepo, userRepo)
	policyUsecase := usecases.NewPolicyUsecase(policyRepo, userRepo)
	nfUsecase := usecases.NewNotificationUsecase(notifRepo)
	reportUsecase := usecases.NewReportUsecase(reportRepo)

	criticalChecks := map[string]handlers.HealthCheckFunc{
		"mysql_primary": func(c context.Context) error { return primaryDB.PingContext(c) },
		"redis_session": func(c context.Context) error { return sessionStore.Ping(c) },
		"kms_keys":      func(c context.Context) error { return kms.Ping(c) },
	}
	degradableChecks := map[string]handlers.HealthCheckFunc{
		"redis_authz_cache": func(c context.Context) error { return authzCache.Ping(c) },
	}
	if replicaDB != nil {
		degradableChecks["mysql_replica"] = func(c context.Context) error { return replicaDB.PingContext(c) }
	}
	healthHandler := handlers.NewHealthHandler(cfg.AppName, cfg.Version, criticalChecks, degradableChecks)
	healthHandler.SetWarnLogger(func(check string, err error) {
		appLogger.Warn("degradable health check failed", zap.String("check", check), zap.Error(err))
	})

	// Hardened Fiber v2 Configuration (Runtime Resilience Spec Bab 1)
	app := fiber.New(fiber.Config{
		Immutable:             true,
		ReadTimeout:           5 * time.Second,
		WriteTimeout:          10 * time.Second,
		IdleTimeout:           60 * time.Second,
		BodyLimit:             1 * 1024 * 1024,
		DisableStartupMessage: false,
		AppName:               "FolksArt IAM Governance API",
		ErrorHandler:          httputil.NewFiberErrorHandler(appLogger),
	})

	// Strict 7-step Middleware Chain Order
	app.Use(middleware.RequestID())
	app.Use(recover.New(recover.Config{
		EnableStackTrace: true,
		StackTraceHandler: func(c *fiber.Ctx, e any) {
			middleware.AppPanicsTotal.WithLabelValues("http").Inc()
			appLogger.For(c.UserContext()).Error("http_panic_recovered", zap.Any("panic", e))
		},
	}))
	app.Use(middleware.AccessLog(appLogger))
	app.Use(middleware.PrometheusRED())
	app.Use(middleware.SecurityHeaders(true))
	app.Use(cors.New(cors.Config{
		AllowOrigins: cfg.CORSAllowedOrigins,
		AllowMethods: "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders: "Content-Type, Authorization, X-Request-ID, X-Device-Id, X-App-Attestation, Idempotency-Key, traceparent",
	}))
	app.Use(middleware.RequestTimeout(5 * time.Second))

	routes.RegisterHandlers(app, routes.HandlerContainer{
		HealthHandler:       healthHandler,
		AuthV1Handler:       handlers.NewAuthV1Handler(authV1Usecase),
		IntrospectHandler:   handlers.NewIntrospectHandler(introspectUsecase),
		SSOHandler:          handlers.NewSSOHandler(ssoUsecase),
		TenantHandler:       handlers.NewTenantHandler(tenantUsecase),
		UserHandler:         handlers.NewUserHandler(userUsecase),
		AuditHandler:        handlers.NewAuditHandler(auditUsecase),
		AuthHandler:         handlers.NewAuthHandler(legacyAuthUsecase),
		RoleHandler:         handlers.NewRoleHandler(roleUsecase),
		ARHandler:           handlers.NewAccessRequestHandler(arUsecase),
		KYCHandler:          handlers.NewKYCHandler(kycUsecase),
		PolicyHandler:       handlers.NewPolicyHandler(policyUsecase),
		NotificationHandler: handlers.NewNotificationHandler(nfUsecase),
		ReportHandler:       handlers.NewReportHandler(reportUsecase),
		SessionStore:        sessionStore,
		RateLimiter:         sessionStore,
		OpaqueMgr:           opaqueMgr,
		AuthZEvaluator:      authZUsecase,
	})

	bgCtx, bgCancel := context.WithCancel(context.Background())
	application := &Application{
		cfg:           cfg,
		logger:        appLogger,
		primaryDB:     primaryDB,
		replicaDB:     replicaDB,
		sessRedis:     sessRedis,
		authzRedis:    authzRedis,
		app:           app,
		healthHandler: healthHandler,
		bgCancel:      bgCancel,
	}

	// Background Pub/Sub listener for L1 AuthZ cache eviction + DB pool metrics sampler
	application.bgWG.Add(1)
	go func() {
		defer application.bgWG.Done()
		_ = authzCache.SubscribeInvalidations(bgCtx, nil)
	}()

	application.bgWG.Add(1)
	go func() {
		defer application.bgWG.Done()
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
				stats := primaryDB.Stats()
				middleware.DBPoolOpenConnections.Set(float64(stats.OpenConnections))
				middleware.DBPoolInUse.Set(float64(stats.InUse))
				middleware.DBPoolWaitSeconds.Set(stats.WaitDuration.Seconds())
			}
		}
	}()

	return application, nil
}

// Run starts the Fiber HTTP server and executes the deterministic 7-step graceful shutdown.
func (a *Application) Run() error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	listenErr := make(chan error, 1)
	go func() {
		listenErr <- a.app.Listen("0.0.0.0:" + a.cfg.Port)
	}()

	select {
	case err := <-listenErr:
		a.Shutdown()
		if err != nil {
			return fmt.Errorf("listen HTTP server: %w", err)
		}
		return nil
	case sig := <-sigCh:
		a.logger.Info("received termination signal; starting 7-step graceful shutdown", zap.String("signal", sig.String()))
		a.Shutdown()
		return nil
	}
}

// Shutdown executes the 7-step deterministic shutdown sequence (Runtime Resilience Spec Bab 4).
func (a *Application) Shutdown() {
	// Step 1-2: Mark readiness probe draining (503) and allow LB drain window.
	a.healthHandler.SetDraining()
	if a.cfg.Shutdown.DrainWait > 0 {
		time.Sleep(a.cfg.Shutdown.DrainWait)
	}

	// Step 3: Stop accepting new HTTP requests and drain in-flight requests within HTTPTimeout.
	httpTimeout := a.cfg.Shutdown.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = 15 * time.Second
	}
	if err := a.app.ShutdownWithTimeout(httpTimeout); err != nil {
		a.logger.Error("fiber HTTP shutdown timeout", zap.Error(err))
	}

	// Step 4-5: Cancel background Pub/Sub & metric loops and wait within WorkerTimeout.
	a.bgCancel()
	done := make(chan struct{})
	go func() {
		a.bgWG.Wait()
		close(done)
	}()
	workerTimeout := a.cfg.Shutdown.WorkerTimeout
	if workerTimeout <= 0 {
		workerTimeout = 10 * time.Second
	}
	select {
	case <-done:
	case <-time.After(workerTimeout):
		a.logger.Warn("background workers did not finish within shutdown timeout")
	}

	// Step 6: Close Redis & MySQL connections cleanly.
	var closeErr error
	if a.authzRedis != nil {
		closeErr = errors.Join(closeErr, a.authzRedis.Close())
	}
	if a.sessRedis != nil {
		closeErr = errors.Join(closeErr, a.sessRedis.Close())
	}
	if a.replicaDB != nil {
		closeErr = errors.Join(closeErr, a.replicaDB.Close())
	}
	if a.primaryDB != nil {
		closeErr = errors.Join(closeErr, a.primaryDB.Close())
	}
	if closeErr != nil {
		a.logger.Error("resource close errors during shutdown", zap.Error(closeErr))
	}
	// Step 7: Logger Sync/Close is handled by cmd/logging.go defer after Application returns.
}
