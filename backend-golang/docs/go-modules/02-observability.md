# Go Module: Observability
> **Belongs to:** `backend/clean_architecture_go.md` — Living Document
> **Last Updated:** See Changelog in `clean_architecture_go.md` Section 0
> **Sections:** §7.3 · §7.17 · §7.19

---

### 7.3. Logging & Observability
- Adopt a structured logger (`zap` or `zerolog`) as the standard, injecting a request-id/correlation-id into every log entry via middleware.
- Expose health check endpoints (`/healthz`, `/readyz`) for liveness/readiness probes.
- Optional: integrate distributed tracing (OpenTelemetry) and metrics (Prometheus).

**Default Log Configuration**

- Initialize the injected Zap logger at the command boundary and close it after request/job producers drain. Bridge existing standard-library logs within that command; do not install a global Zap logger.
- **Outputs**: stdout and file output default to enabled. Set `LOG_TO_FILE=false` for containers with runtime-managed retention. At least one output must remain enabled. Invalid logging levels, booleans, or enabled file settings fail startup.
- **Storage**: `LOG_DIRECTORY` defaults to `./logs` relative to the process working directory. Missing directories are created with mode `0700`; newly created files use `0600`. Existing directory permissions are preserved. Restrict write access to the service owner.
- **Names**: active files are `{APP_NAME}-{yyyy-mm-dd}.log` in the process's local timezone. The owned rolling writer closes the previous day's sink and opens the new day on each write or maintenance tick, including idle periods. It replaces the previous startup-date-only lumberjack configuration, which did not implement daily rotation.
- **Size rotation**: `LOG_MAX_SIZE_MB=100` bounds each active file. A write that would exceed it closes the sink and archives it as `{APP_NAME}-{yyyy-mm-dd}T{hh-mm-ss}.{nanoseconds}.log`, then opens a new daily sink. Individual entries exceeding the limit are rejected and reported; archives are never overwritten on name collisions.
- **Housekeeping**: run once at startup and every `LOG_MAINTENANCE_INTERVAL` (default `1m`, range `1s`–`24h`), even without traffic. Retain at most `LOG_MAX_BACKUPS=30` archives and remove archives older than `LOG_RETENTION_DAYS=21` based on encoded timestamps. Age is elapsed 24-hour periods, not calendar-day arithmetic. Both limits must be positive; zero does not mean unlimited. Supported ranges: size `1`–`1048576` MiB, backup count `1`–`1000000`, retention `1`–`36500` days.
- **Compression**: `LOG_COMPRESS=true` compresses retained, closed archives after deleting expired/excess archives. The source is preserved if compression fails, and each operation removes only its own temporary file. Existing compressed files are never overwritten. Interrupted-process `.gz.tmp` files are preserved for operator inspection rather than deleted blindly.
- **Ownership**: a persistent `{APP_NAME}.lock` file uses an advisory exclusive lock for Linux/macOS. A second cooperating process targeting the same stream fails startup. Scheduler and migration commands append `-scheduler` and `-migrate` to the stream name. Other replicas need separate directories or names. Do not unlink ownership lock files or independently rotate/clean the same stream using logrotate, cron scripts, or another logger.
- **Cleanup scope**: process only exact daily/size-archive names for that stream, including `.log.gz`. Skip the current day's daily file, future timestamps, non-regular files, symlinks, and hard links to the active sink. Previous date-only logs and the old lumberjack `{APP_NAME}-{startup-day}-{rotation-timestamp}.log[.gz]` format remain eligible. Stop old application versions before starting the new owner; legacy writers did not acquire the ownership lock.
- **Capacity**: the size threshold applies per file. Backup cleanup occurs on maintenance ticks, so bursts may temporarily exceed the backup count. Budget disk space for the active file, retained archives, archives created between ticks, compression workspace, and all instances; these settings are not a hard total-disk quota.
- **Failures**: write errors go to Zap's independent stderr error sink. Rotation, reopen, deletion, and compression errors are surfaced; maintenance failures go directly to stderr and are retried on the next scheduled tick. Recovery does not delete or truncate unrelated logs.
- **Shutdown**: stop producers and drain requests/jobs, then stop/join the logging maintenance worker, sync the sink, close its descriptor, and release ownership. Command failures return to the entrypoint so cleanup can run before process exit. Abrupt process termination cannot guarantee flushing.
- **Git exclusion**: runtime logs stay under the ignored `logs/` directory. Execution/activity records belong in the separately ignored root `storage/` directory.

**Open-deleted file recovery**

Before each write and maintenance tick, compare the active pathname with the held descriptor. If the file was removed or replaced, close the old descriptor before reopening the daily path; if reopen fails, report the error and retry on the next operation. This prevents the application from continuing indefinitely to write into an unlinked file. It does not close descriptors owned by external readers or collectors.

When disk usage remains high after housekeeping, diagnose the owning processes and open-deleted descriptors. On Linux, read-only checks such as `lsof +L1`, targeted `/proc/<pid>/fd` inspection, and `df`/`du` on the same filesystem help investigate. A `df`/`du` difference alone is not proof of a ghost file. Coordinate the collector/service's supported reopen or graceful restart, then verify descriptor release, writes to the intended file, and filesystem usage. Do not truncate descriptors or delete logs as unsolicited recovery. Collectors must tolerate rotation/compression and finish reading archives before removal when delivery guarantees require it.

**Verification**

Use isolated temporary directories to test deleted/replaced active files, failed reopen followed by recovery, day changes without traffic, size rotation, ownership conflicts, retention exclusions, compression failures, concurrent writes, and worker shutdown. Run race checks for concurrent lifecycle changes. Verify the old application descriptor is closed and new writes reach the new sink; do not assert exact free-space changes on a shared filesystem.

---

### 7.17. Request ID / Correlation ID for Tracing
To trace a single request end-to-end — across application logs, query debug logs (7.15), and audit trail entries (7.16) — every request must carry a unique identifier from the moment it enters the system until it completes.

**Generation & propagation**
- Generate a request-id at the outermost entry point: HTTP middleware for the handler layer, or at the root command for CLI/worker entry points (7.13). Use a UUID (`google/uuid`, v4 or v7) or a sortable ID (`ulid`) — v7/ULID is preferable since it's time-sortable, making log inspection easier.
- If the request arrives with an existing `X-Request-ID` header (e.g., propagated from an upstream gateway/load balancer), reuse it when it contains 1–128 ASCII letters, digits, dots, underscores, or hyphens; otherwise generate a fresh UUID.
- Store the request-id in `context.Context` via the `ctxutil` helper from 7.5, immediately after generation, so it's available to every downstream usecase/repository call without needing to be passed explicitly as a function argument.
- Echo the request-id back in the response header (`X-Request-ID`) so clients can reference it when reporting issues.

```go
func RequestIDMiddleware(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        reqID := r.Header.Get("X-Request-ID")
        if reqID == "" {
            reqID = uuid.NewString()
        }
        ctx := ctxutil.WithRequestID(r.Context(), reqID)
        w.Header().Set("X-Request-ID", reqID)
        next.ServeHTTP(w, r.WithContext(ctx))
    })
}
```

**Wiring it into logs and audit trail**
- The structured logger (7.3) must be configured to automatically attach the request-id from context to every log line within that request's lifecycle — typically via a per-request child logger (`logger.With(zap.String("request_id", ctxutil.RequestID(ctx)))`) created once in the middleware and passed/stored in context alongside the id.
- Query debug logs (7.15) inherit the same per-request logger, so a slow or suspicious query can be traced back to the exact request that triggered it.
- The `AuditLogger` (7.16) must read `request_id` from context and store it as a column on `audit_logs`, alongside `actor_id`. This closes the loop: given a `request_id` from a user complaint or incident, an engineer can grep application logs for that id *and* query `audit_logs WHERE request_id = ?` to get the complete picture.
- For async/background work (workers, queue consumers), generate a new request-id per job but optionally carry the originating HTTP request-id as a separate `parent_request_id` field, preserving traceability across service/process boundaries.

**Note on distributed tracing**: if OpenTelemetry tracing (7.3) is adopted later, the request-id can be aligned with (or replaced by) the OTel `trace_id`, since both serve the same correlation purpose — avoid maintaining two parallel, unrelated identifiers once distributed tracing is in place.

---

### 7.19. Application Versioning & Health Check
Every derivative project needs a reliable way to answer "what version is actually running right now" — especially across multiple environments and container deployments — and to verify the service is alive and ready to serve traffic.

**7.19.1 Application Versioning**

- **Build-time version injection**: avoid hardcoding a version string in source. Inject it at compile time via `-ldflags`, so the same source tree produces a uniquely identifiable binary per build:

```bash
go build -ldflags "\
  -X main.version=$(git describe --tags --always) \
  -X main.commit=$(git rev-parse --short HEAD) \
  -X main.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o bin/app ./main.go
```

```go
var (
    version   = "dev"     // overridden via -ldflags at build time
    commit    = "none"
    buildTime = "unknown"
)
```

- **Semantic versioning**: tag releases following `MAJOR.MINOR.PATCH` (e.g., `v1.4.2`); `git describe --tags` naturally falls back to a commit-based pseudo-version when no tag is present, which is useful for `dev`/`staging` builds.
- **Dockerfile wiring**: pass the same values as build args into the multi-stage `Dockerfile` (7.14):

```dockerfile
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_TIME=unknown
RUN go build -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" -o /app/bin/app ./main.go
```

- **CLI exposure**: add an `app version` Cobra subcommand (7.13) that prints version/commit/build-time.
- **HTTP exposure**: expose a lightweight `GET /version` endpoint returning the same metadata as JSON, following the standard response envelope (6.3).

**7.19.2 Health Check**

Distinguish **liveness** from **readiness** — they answer different questions and should not be conflated into a single endpoint:

- **`GET /healthz` (liveness)** — answers "is the process alive and not deadlocked?". Should be extremely cheap (no downstream calls), just confirming the HTTP server itself can respond.
- **`GET /readyz` (readiness)** — answers "can this instance actually serve traffic right now?". Actively checks downstream dependencies: DB (`db.PingContext(ctx)`), Redis (`PING`), and any optional data stores in use.

```go
func ReadyzHandler(db *sql.DB, cache domain.Cache) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
        defer cancel()

        checks := map[string]string{}
        status := http.StatusOK

        if err := db.PingContext(ctx); err != nil {
            checks["database"] = "down"
            status = http.StatusServiceUnavailable
        } else {
            checks["database"] = "up"
        }

        if err := cache.Ping(ctx); err != nil {
            checks["redis"] = "down"
            status = http.StatusServiceUnavailable
        } else {
            checks["redis"] = "up"
        }

        w.WriteHeader(status)
        json.NewEncoder(w).Encode(map[string]any{"checks": checks})
    }
}
```

- **Response format**: `/healthz` and `/readyz` intentionally bypass the standard envelope (6.3) — orchestrators expect a plain HTTP status code (200/503) and minimal body.
- **Embed version in health responses**: include `version`/`commit` in the `/readyz` payload for immediate incident triage.
- **Timeouts matter**: every downstream check in `/readyz` must run under a short `context.WithTimeout` — a hung dependency must not hang the readiness probe itself.
- **Don't leak internals**: keep payload limited to up/down status per dependency, never raw connection strings or error stack traces.
