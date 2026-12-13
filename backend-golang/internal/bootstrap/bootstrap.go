package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"folksart-be/backend-golang/config"
	"folksart-be/backend-golang/httputil"
	"folksart-be/backend-golang/internal/clients"
	"folksart-be/backend-golang/internal/domain"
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
	sodRepo := repositories.NewSoDRepository(primaryDB)
	ksRepo := repositories.NewKillSwitchRepository(primaryDB)
	scimRepo := repositories.NewSCIMRepository(primaryDB)
	reviewRepo := repositories.NewAccessReviewRepository(primaryDB)
	recRepo := repositories.NewSupportRecoveryRepository(primaryDB)
	uow := repositories.NewUnitOfWork(primaryDB)

	otpClient := clients.NewFailoverOTPClient(nil, cfg.OTP.PrimaryURL, cfg.OTP.BackupURL, cfg.OTP.APIKey, cfg.OTP.Timeout, cfg.OTP.StubDelivery,
		func(provider, status string) {
			middleware.OTPDeliveryTotal.WithLabelValues(provider, status).Inc()
		}).WithResendPrimary(cfg.OTP.ResendAPIKey, cfg.OTP.ResendFrom).WithBackupAPIKey(cfg.OTP.BackupAPIKey)
	if !strings.EqualFold(cfg.Environment, "production") && cfg.OTP.StubDelivery {
		// DEV ONLY: no OTP provider configured, so print the code to the console for local testing.
		otpClient.WithStubSink(func(channel, destination, code, purpose string) {
			appLogger.Warn("DEV-ONLY OTP stub delivery (never enabled in production)",
				zap.String("purpose", purpose), zap.String("channel", channel),
				zap.String("destination", logger.MaskString(destination)), zap.String("otp_code", code))
		})
	}
	oidcClient := clients.NewOIDCClient(nil).WithAllowLoopbackHTTP(
		!strings.EqualFold(cfg.Environment, "production") && strings.EqualFold(os.Getenv("ALLOW_LOOPBACK_HTTP_OIDC"), "true"),
	)
	arthapayClient := clients.NewArthaPayClient(nil, cfg.ArthaPayBaseURL)
	kycStore, err := clients.NewLocalObjectStore(cfg.KYC.StorageDir)
	if err != nil {
		return nil, fmt.Errorf("init KYC object storage: %w", err)
	}
	var avScanner domain.AVScanner
	if cfg.KYC.ClamAVAddr != "" || strings.EqualFold(cfg.Environment, "development") {
		avScanner = clients.NewAVScanner(cfg.KYC.ClamAVAddr)
	}

	// Usecases
	fallbackFn := func(dep, reason string) {
		middleware.AppFallbackTotal.WithLabelValues(dep, reason).Inc()
	}
	epochPub := usecases.NewAuthZEpochPublisher(sessionStore, authzCache, fallbackFn)
	authZUsecase := usecases.NewAuthZUsecase(authZRepo, sessionStore, authzCache, fallbackFn).WithEpochPublisher(epochPub)
	reconcileCtx, cancelReconcile := context.WithTimeout(ctx, 5*time.Second)
	if err := epochPub.ReconcileFromPrimary(reconcileCtx, authZRepo); err != nil {
		appLogger.Warn("startup authz epoch reconciliation failed; Primary fallback active until recovered", zap.Error(err))
	}
	cancelReconcile()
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
		OTPRateLimiter: sessionStore,
		Hasher:         hasher,
		OpaqueMgr:      opaqueMgr,
		KMS:            kms,
		BlindIndexKey:  blindKey,
		AuthZEvaluator: authZUsecase,
	})
	introspectUsecase := usecases.NewIntrospectUsecase(
		sessionStore, sessionRepo, userRepo, clientRepo, opaqueMgr, phantomMgr, authZUsecase,
		func() bool { return cfg.RedisWarmupMode },
	).WithAuthoritativeGuard(authZRepo, uow)
	ssoUsecase := usecases.NewSSOUsecase(
		cfg.Security, tenantRepo, userRepo, sessionRepo, authZRepo, uow,
		sessionStore, oidcClient, opaqueMgr, kms, blindKey, authZUsecase,
	)
	tenantUsecase := usecases.NewTenantUsecase(tenantRepo, sessionStore, authzCache, cfg.Security.DefaultTenantSlug).
		WithKillSwitchDeps(ksRepo, authZRepo, auditRepo, uow)

	userUsecase := usecases.NewUserUsecaseWithDeps(usecases.UserUsecaseDeps{
		UserRepo:     userRepo,
		TenantRepo:   tenantRepo,
		RoleRepo:     roleRepo,
		SessionRepo:  sessionRepo,
		SessionStore: sessionStore,
		AuthZRepo:    authZRepo,
		AuthZCache:   authzCache,
		AuditRepo:    auditRepo,
		UoW:          uow,
		EpochPub:     epochPub,
		KMS:          kms,
		BlindIdxKey:  blindKey,
	})
	auditUsecase := usecases.NewAuditUsecase(auditRepo)
	legacyAuthUsecase := usecases.NewAuthUsecase(userRepo, sessionRepo, arthapayClient)
	roleUsecase := usecases.NewRoleUsecaseWithDeps(usecases.RoleUsecaseDeps{
		RoleRepo:       roleRepo,
		PermRepo:       permRepo,
		AuthZRepo:      authZRepo,
		SoDRepo:        sodRepo,
		UoW:            uow,
		SessionStore:   sessionStore,
		AuthZCache:     authzCache,
		EpochPublisher: epochPub,
		OnFallback:     fallbackFn,
	})
	arUsecase := usecases.NewAccessRequestUsecaseWithDeps(usecases.AccessRequestUsecaseDeps{
		ARRepo:         arRepo,
		RoleRepo:       roleRepo,
		AuthZRepo:      authZRepo,
		SoDRepo:        sodRepo,
		AuthZ:          authZUsecase,
		IdemRepo:       idemRepo,
		UoW:            uow,
		EpochPublisher: epochPub,
	})
	sodUsecase := usecases.NewSoDUsecase(sodRepo, roleRepo, uow)
	scimUsecase := usecases.NewSCIMUsecase(
		tenantRepo, scimRepo, userRepo, roleRepo, authZRepo, sessionRepo, sessionStore, epochPub, kms, blindKey, uow,
	)
	reviewUsecase := usecases.NewAccessReviewUsecase(reviewRepo, roleRepo, authZRepo, idemRepo, auditRepo, epochPub, uow)
	recUsecase := usecases.NewSupportRecoveryUsecase(recRepo, userRepo, roleRepo, authZRepo, sessionRepo, sessionStore, idemRepo, auditRepo, uow)
	kycUsecase := usecases.NewKYCUsecaseWithDeps(usecases.KYCUsecaseDeps{
		KYCRepo:       kycRepo,
		DocRepo:       kycRepo.(domain.KYCDocumentTransferRepository),
		IdentityRepo:  kycRepo.(domain.KYCIdentityAndQueueRepository),
		UserRepo:      userRepo,
		RoleRepo:      roleRepo,
		AuthZRepo:     authZRepo,
		AuthZ:         authZUsecase,
		IdemRepo:      idemRepo,
		CredRepo:      credRepo,
		UoW:           uow,
		Storage:       kycStore,
		Scanner:       avScanner,
		KMS:           kms,
		AuditRepo:     auditRepo,
		NotifRepo:     notifRepo,
		SigningKey:    []byte(cfg.Security.KMSMasterKey),
		BlindIndexKey: blindKey,
	})
	mfaPhase2Usecase := usecases.NewMFAPhase2Usecase(userRepo, credRepo, sessionStore, opaqueMgr, uow)
	accountClosureUsecase := usecases.NewAccountClosureUsecase(
		userRepo, sessionRepo, sessionStore, authZRepo, auditRepo, idemRepo, arthapayClient, uow, cfg.ArthaPayWebhookSecret,
	)
	walletOutboxUsecase := usecases.NewWalletOutboxUsecase(outboxRepo, userRepo.(domain.UserAccountLifecycleRepository), arthapayClient)
	policyUsecase := usecases.NewPolicyUsecaseWithDeps(policyRepo, userRepo, authZRepo, uow, epochPub)
	nfUsecase := usecases.NewNotificationUsecaseWithDeps(notifRepo, authZRepo, uow)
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
	app := fiber.New(BuildFiberConfig(cfg, appLogger))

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

	authV1Handler := handlers.NewAuthV1Handler(authV1Usecase, 4*time.Second, func(operation string) {
		appLogger.Warn("anonymous_auth_request_processing_failed", zap.String("operation", operation))
	}).WithMFAPhase2(mfaPhase2Usecase)
	routes.RegisterHandlers(app, routes.HandlerContainer{
		HealthHandler:          healthHandler,
		AuthV1Handler:          authV1Handler,
		IntrospectHandler:      handlers.NewIntrospectHandler(introspectUsecase),
		SSOHandler:             handlers.NewSSOHandler(ssoUsecase),
		TenantHandler:          handlers.NewTenantHandler(tenantUsecase),
		UserHandler:            handlers.NewUserHandler(userUsecase),
		AuditHandler:           handlers.NewAuditHandler(auditUsecase),
		AuthHandler:            handlers.NewAuthHandler(legacyAuthUsecase),
		RoleHandler:            handlers.NewRoleHandler(roleUsecase),
		ARHandler:              handlers.NewAccessRequestHandler(arUsecase),
		KYCHandler:             handlers.NewKYCHandler(kycUsecase),
		PolicyHandler:          handlers.NewPolicyHandler(policyUsecase),
		NotificationHandler:    handlers.NewNotificationHandler(nfUsecase),
		ReportHandler:          handlers.NewReportHandler(reportUsecase),
		AccountHandler:         handlers.NewAccountHandler(accountClosureUsecase),
		SCIMHandler:            handlers.NewSCIMHandler(scimUsecase),
		SoDHandler:             handlers.NewSoDHandler(sodUsecase),
		AccessReviewHandler:    handlers.NewAccessReviewHandler(reviewUsecase),
		SupportRecoveryHandler: handlers.NewSupportRecoveryHandler(recUsecase),
		EnableLegacyRoutes:     strings.EqualFold(cfg.Environment, "development"),
		SessionStore:           sessionStore,
		RateLimiter:            sessionStore,
		IdemRepo:               idemRepo,
		OpaqueMgr:              opaqueMgr,
		AuthZEvaluator:         authZUsecase,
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

	contactAlerts := usecases.NewContactAlertUsecase(outboxRepo, userRepo, kms, otpClient)
	application.bgWG.Add(1)
	go func() {
		defer application.bgWG.Done()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				batchCtx, cancelBatch := context.WithTimeout(bgCtx, 5*time.Second)
				for range 20 {
					found, err := contactAlerts.DeliverNext(batchCtx)
					if err != nil {
						appLogger.Warn("contact-change alert could not be processed", zap.Error(err))
						break
					}
					if !found {
						break
					}
				}
				cancelBatch()
			}
		}
	}()

	// Single-host epoch reconciliation recovery loop (no-op unless pending/dirty).
	if strings.TrimSpace(cfg.ArthaPayBaseURL) != "" {
		application.bgWG.Add(1)
		go func() {
			defer application.bgWG.Done()
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
					wCtx, cancelW := context.WithTimeout(bgCtx, 5*time.Second)
					for range 10 {
						found, err := walletOutboxUsecase.ProcessNext(wCtx, "api-outbox-worker")
						if err != nil {
							appLogger.Debug("wallet outbox processing deferred", zap.Error(err))
							break
						}
						if !found {
							break
						}
					}
					cancelW()
				}
			}
		}()
	}
	application.bgWG.Add(1)
	go func() {
		defer application.bgWG.Done()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
				if !epochPub.NeedsReconcile() {
					continue
				}
				tickCtx, cancelTick := context.WithTimeout(bgCtx, 3*time.Second)
				if err := epochPub.ReconcileFromPrimary(tickCtx, authZRepo); err != nil {
					appLogger.Warn("periodic authz epoch reconciliation retry failed", zap.Error(err))
				} else {
					appLogger.Info("periodic authz epoch reconciliation recovered")
				}
				cancelTick()
			}
		}
	}()

	// Periodic JIT access expiry sweeper (revokes expired JIT user_roles and marks access_requests expired).
	if p3, ok := arUsecase.(domain.AccessRequestPhase3Usecase); ok {
		application.bgWG.Add(1)
		go func() {
			defer application.bgWG.Done()
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-t.C:
					sCtx, cancelS := context.WithTimeout(bgCtx, 5*time.Second)
					_, _ = p3.ExpireOverdueJIT(sCtx)
					cancelS()
				}
			}
		}()
	}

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
		listenErr <- a.app.Listen(net.JoinHostPort(a.cfg.BindHost, a.cfg.Port))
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

// BuildFiberConfig builds the hardened Fiber v2 configuration, enabling trusted proxy
// X-Forwarded-For extraction only when TRUSTED_PROXIES is configured (SEC-02).
func BuildFiberConfig(cfg config.Config, appLogger *logger.Logger) fiber.Config {
	fcfg := fiber.Config{
		Immutable:             true,
		ReadTimeout:           5 * time.Second,
		WriteTimeout:          10 * time.Second,
		IdleTimeout:           60 * time.Second,
		DisableStartupMessage: false,
		BodyLimit:             12 * 1024 * 1024,
		AppName:               "FolksArt IAM Governance API",
		EnableIPValidation:    true,
	}
	if appLogger != nil {
		fcfg.ErrorHandler = httputil.NewFiberErrorHandler(appLogger)
	}
	if len(cfg.TrustedProxies) > 0 {
		proxyHeader := strings.TrimSpace(cfg.ProxyHeader)
		if proxyHeader == "" {
			proxyHeader = fiber.HeaderXForwardedFor
		}
		fcfg.EnableTrustedProxyCheck = true
		fcfg.TrustedProxies = append([]string(nil), cfg.TrustedProxies...)
		fcfg.ProxyHeader = proxyHeader
	}
	return fcfg
}
