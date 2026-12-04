# FolksArt IAM Identity Governance Suite
## Strategic Development Plan & Architectural Roadmap (`next-plan.md`)

> **Document Version:** 1.0.0  
> **Date:** August 17, 2026  
> **Author:** Senior Backend & Solutions Architecture Team  
> **Target Project:** `folksart-be / backend-golang`  
> **Status:** Approved for Implementation Roadmap  

---

## 1. Executive Summary & Current State Evaluation

The **FolksArt IAM Identity Governance Suite** is a high-performance backend microservice built with Go 1.21+, Fiber v2, Zap Logger, and Cobra CLI, adhering to Clean Architecture principles.

### 1.1 Current Architecture Highlights
* **Clean Layering:** Separation of concerns into `domain`, `dto`, `usecases`, `repositories`, `handlers`, `middleware`, and `config`.
* **Cobra CLI Engine:** Operational subcommands for `serve`, `migrate`, and `scheduler`.
* **Standardized Logging:** Zap Logger with Lumberjack rotation, JSON formatting, and request ID context injection.

### 1.2 Identified Technical Debt & Gaps
* **In-Memory & Stubbed Modules:** Only the `User` and `Audit` modules are currently wired to the MySQL database. Other core modules (`Auth`, `Role & Permissions`, `Access Request`, `KYC`, `Policy Engine`, `Notification`, `Report`) use static mock data or in-memory stubs.
* **Database Schema Divergence:** Discrepancy between `schema.sql` (defining `iam_users`) and `migrations/000001_init_schema.up.sql` (defining `users` with missing enterprise fields such as `password_hash`, `tenant_id`, `user_type`, and `is_verified`).
* **Absence of Distributed State:** Redis is absent, resulting in in-memory single-node rate limiting and the lack of token blacklisting/revocation.
* **Missing Enterprise IAM Governance Capabilities:** Absence of real multi-level access request workflows, dynamic ABAC/CEL policy evaluation, cryptographic audit log tamper-proofing, and SSO/SCIM 2.0 interoperability.

---

## 2. Business & Functional Enhancements Roadmap

```mermaid
graph TD
    A[FolksArt IAM Core] --> B[Full Database Persistence]
    A --> C[Enterprise Authentication & MFA]
    A --> D[Dynamic Policy & ABAC Engine]
    A --> E[Governance & JIT Access Workflows]
    A --> F[Tamper-Proof Audit & Compliance]
    A --> G[SSO & SCIM 2.0 Integration]

    B --> B1[Roles, Permissions & UserRoles Tables]
    B --> B2[AccessRequests & Approvals Tables]
    B --> B3[KYC Verifications & S3 Storage]
    B --> B4[Policies & Rules Schema]

    C --> C1[Argon2id/Bcrypt + Lockout Policy]
    C --> C2[Refresh Token Rotation & Revocation]
    C --> C3[TOTP RFC 6238 & WebAuthn / Passkeys]

    D --> D1[Google CEL / OPA Engine]
    D --> D2[Context-Aware Authorization]

    E --> E1[Multi-Level Approval Matrix]
    E --> E2[Just-In-Time / Time-to-Live Access]

    F --> F1[HMAC / Merkle Tree Hash Chaining]
    F --> F2[SOC 2 / ISO 27001 Compliance Export]

    G --> G1[SAML 2.0 & OIDC Federation]
    G --> G2[SCIM 2.0 RFC 7643/7644 Provisioning]
```

### 2.1 Full Persistence & Relational Schema Mapping
1. **Role-Based Access Control (RBAC)**:
   * Implement relational tables: `roles`, `permissions`, `role_permissions`, and `user_roles`.
   * Create `RoleRepository` and `PermissionRepository` to replace static role slices.
   * Support tenant-scoped and department-scoped custom roles with granular permission keys (e.g., `iam:users:write`, `iam:audit:read`, `iam:policy:evaluate`).
2. **Access Request & Approval Workflow**:
   * Implement `access_requests` and `access_request_approvals` tables.
   * Build multi-level approval hierarchies: Requester $\rightarrow$ Department Manager $\rightarrow$ Security Officer $\rightarrow$ Automated Provisioning.
   * Support automatic SLA expiration and ticket state machine (`pending`, `approved`, `rejected`, `expired`, `revoked`).
3. **KYC Verification & Document Storage**:
   * Implement `kyc_verifications` and `kyc_documents` tables.
   * Integrate secure object storage (AWS S3 / MinIO / Google Cloud Storage) with server-side AES-256 encryption.
   * Provide presigned upload and download URLs with time-limited tokens to avoid direct binary handling through the web server.
4. **Dynamic Reporting & Time-Series Risk Analytics**:
   * Replace static mock summaries in `report_usecase.go` with aggregated SQL queries.
   * Compute real-time metrics: Identity Risk Velocity, KYC Approval Latency, Role Drift, and Privileged Session Frequency.

### 2.2 Enterprise Authentication & Credential Security
1. **Production-Grade Password Management**:
   * Add `password_hash`, `failed_attempts`, `locked_until`, and `password_changed_at` to `iam_users`.
   * Utilize **Argon2id** (preferred) or **Bcrypt (cost factor 12+)**.
   * Enforce account lockout policy after 5 consecutive failed attempts with automatic unlocking or administrative reset.
2. **Refresh Token Rotation (RTR) & Session Blacklist**:
   * Adopt dual-token architecture: Access Token (JWT, 15m expiration) + Refresh Token (cryptographically random UUID/token stored in Redis/DB, 7d expiration).
   * Implement token reuse detection: If a compromised refresh token is reused, immediately invalidate the entire session family.
3. **Multi-Factor Authentication (MFA / 2FA)**:
   * **TOTP (RFC 6238)**: Time-based One-Time Password generation with encrypted secret storage, QR code enrollment, and hashed single-use recovery codes.
   * **FIDO2 / WebAuthn**: Support for hardware security keys (YubiKey) and Passkeys.

### 2.3 Dynamic Policy Engine (ABAC / Context-Aware Authorization)
1. **Google Common Expression Language (CEL) / OPA Rego Integration**:
   * Replace hardcoded `{ "decision": "allow" }` in `policy_usecase.go` with dynamic expression evaluation.
   * Evaluate request attributes in real-time:
     * **Subject:** `user.role`, `user.department`, `user.risk_score`, `user.mfa_enabled`.
     * **Resource:** `resource.type`, `resource.classification`, `resource.tenant_id`.
     * **Environment:** `request.time`, `request.ip_subnet`, `request.geo_country`, `request.device_trusted`.
2. **Separation of Duties (SoD) Conflict Detection**:
   * Automatic policy checks to prevent toxic combinations of roles (e.g., an operator cannot simultaneously hold `Billing Operator` and `Financial Auditor` roles).

### 2.4 Privileged Access Management (PAM) & Just-In-Time (JIT) Elevation
1. **Time-Bound Privileged Sessions**:
   * Enable users to request temporary elevation to administrative roles for a specified duration (e.g., 2 to 8 hours).
2. **Automated De-provisioning Engine**:
   * Integrate background worker in `cmd/scheduler.go` to automatically poll and revoke expired JIT access grants, emitting critical severity audit logs upon revocation.

### 2.5 Cryptographically Tamper-Proof Audit Logging
1. **Merkle Tree / Hash Chaining (Blockchain-inspired Integrity)**:
   * Enhance `audit_logs` with `previous_hash` and `current_hash` columns.
   * `current_hash = HMAC_SHA256(secret, id + timestamp + actor + action + target + severity + previous_hash)`.
2. **Audit Verification & Signing Endpoint**:
   * Upgrade `/api/v1/audit-logs/sign` and `/api/v1/audit-logs/verify` to validate continuous hash chain integrity, ensuring forensic non-repudiation for SOC 2 Type II and ISO 27001 audits.

### 2.6 Enterprise Identity Protocols (SSO & SCIM 2.0)
1. **Federated Single Sign-On (SSO)**:
   * Support OpenID Connect (OIDC) and SAML 2.0 identity providers (Google Workspace, Microsoft Entra ID / Azure AD, Okta, Keycloak).
2. **SCIM 2.0 (RFC 7643 / RFC 7644)**:
   * Provide inbound SCIM endpoints (`/scim/v2/Users`, `/scim/v2/Groups`) to enable automated employee onboarding/offboarding from enterprise HRIS systems.

---

## 3. Technical, Architecture & Performance Enhancements

### 3.1 Redis Integration & Distributed State Management
* **Distributed Rate Limiting:** Transition from Fiber's in-memory rate limiter to a Redis-backed Sliding Window Rate Limiter to support horizontal multi-instance deployments.
* **High-Speed Session & Token Store:** Redis for active session tracking, token blacklisting on logout, and MFA verification challenges.
* **Query Caching with Singleflight Protection:** Cache frequent directory listings and role permission sets in Redis with `singleflight.Group` to prevent cache stampedes (*thundering herd*).

### 3.2 Database Unit of Work (Transaction Manager)
* Implement a database-agnostic `UnitOfWork` / `TransactionManager` interface injected into usecases.
* Enables atomic operations spanning multiple repositories (e.g., `CreateUser` + `AssignDefaultRoles` + `RecordAuditLog`) within a single ACID transaction without leaking `*sql.Tx` into the business layer.

### 3.3 Asynchronous Event-Driven Processing
* Integrate background worker queues (Redis Streams / Asynq / RabbitMQ):
  * **Asynchronous Audit Ingestion:** Decouple audit logging from the critical HTTP request path for sub-10ms API latencies.
  * **Notification Dispatching:** Asynchronous email/SMS/webhook triggers for security alerts and approval requests.

### 3.4 Strict Standard Compliance & Response Envelopes
* Ensure all endpoints comply with the Artech Clean Architecture response standard:
  ```json
  {
    "code": "00",
    "message": "Success",
    "data": { ... },
    "meta": { "page": 1, "pageSize": 20, "totalRows": 150, "totalPages": 8 }
  }
  ```
* Standardize error responses with internal error codes and correlation tracking:
  ```json
  {
    "code": "40001",
    "message": "Validation failed",
    "errors": [
      { "field": "email", "message": "must be a valid corporate email" }
    ],
    "requestId": "req-01J8X9Z3K7Q2N4P5R6S7T8U9V0",
    "meta": null
  }
  ```

---

## 4. Observability, Reliability & SRE Hardening

### 4.1 Production Health Probes
* Refactor `/api/v1/health/ready` to perform real dependency healthchecks (`db.PingContext(ctx)`, `redis.Ping(ctx)`).
* Implement `/api/v1/health/live` for lightweight Kubernetes liveness probes.

### 4.2 Prometheus Metrics & OpenTelemetry (OTel)
* Expose `/metrics` endpoint with Prometheus metrics:
  * HTTP request durations, status code distribution, and active connections.
  * MySQL connection pool metrics (`OpenConnections`, `InUse`, `WaitDuration`).
  * Usecase execution latencies and cache hit/miss ratios.
* OpenTelemetry instrumentation for distributed tracing across services.

### 4.3 Database Migrations Synchronization
* Consolidate migration files under `migrations/` to cover all database schemas:
  * `000001_create_iam_users.up.sql`
  * `000002_create_rbac_tables.up.sql`
  * `000003_create_access_requests.up.sql`
  * `000004_create_policies_and_kyc.up.sql`
  * `000005_create_audit_logs.up.sql`
* Ensure `go run main.go migrate` executes deterministically in CI/CD pipelines.

### 4.4 Automated Testing & Code Quality
* Table-driven unit tests for all usecase files (`*_usecase_test.go`) utilizing `testify/mock`.
* Target test coverage threshold $\ge 80\%$.
* Integration test suite using `testcontainers-go` for automated MySQL and Redis container spin-up during CI pipeline runs.

---

## 5. Implementation Roadmap & Prioritization Matrix

| Phase | Priority | Epic / Feature Focus | Target Deliverables |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **P0 (Critical)** | **Data Layer & Core Auth Security** | • Unified database migration scripts<br>• Real `UserRepository` with password hashing (Argon2id/Bcrypt)<br>• Refresh Token Rotation & Session revocation in Redis/DB<br>• Readiness & Liveness probes with real DB ping |
| **Phase 2** | **P0 (Critical)** | **RBAC & Governance Persistence** | • `RoleRepository`, `PermissionRepository`, and `UserRoleRepository`<br>• Real `AccessRequestRepository` with multi-level approval states<br>• Unit of Work / Transaction Manager implementation<br>• Response envelope harmonization with Request ID & Error fields |
| **Phase 3** | **P1 (High)** | **Enterprise MFA & Caching Layer** | • TOTP (RFC 6238) 2FA integration & recovery codes<br>• Redis caching layer with Singleflight protection<br>• Distributed Redis sliding window rate limiter<br>• Unit test coverage expansion to $\ge 80\%$ with mocks |
| **Phase 4** | **P1 (High)** | **Policy Engine & Asynchronous Tasks** | • Google CEL / OPA dynamic ABAC evaluation<br>• JIT (Just-In-Time) access elevation & automatic expiry worker<br>• Asynchronous audit & notification worker queue (Asynq/Redis) |
| **Phase 5** | **P2 (Advanced)** | **Compliance, SSO & Interoperability** | • Tamper-proof cryptographic audit log hash chaining<br>• OIDC / SAML 2.0 enterprise SSO federation<br>• Inbound SCIM 2.0 identity provisioning endpoints<br>• Prometheus `/metrics` exporter & OpenTelemetry tracing |

---

## 6. Conclusion & Next Action

This strategic plan elevates **FolksArt IAM Identity Governance Suite** from a boilerplate prototype into a resilient, scalable, and compliant enterprise identity governance platform.

**Recommended Immediate Next Step:**
Execute **Phase 1** by standardizing database migrations, updating the `iam_users` schema with password security columns, and implementing the full `AuthUsecase` and `RoleRepository`.
