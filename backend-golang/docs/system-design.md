# FolksArt IAM Identity Governance Suite
# Technical System Design Document (`system-design.md`)

> **Document Version:** 1.0.0  
> **Date:** August 17, 2026  
> **Author:** Senior Backend & Solutions Architecture Team  
> **Standard Compliance:** Artech Technical Documentation Standards (`01-api-contract.md`, `02-sequence-diagram.md`, `03-activity-diagram-business.md`, `04-activity-diagram-system.md`)  
> **Target Service:** `folksart-be / backend-golang`  

---

## 1. System Architecture Overview

The **FolksArt IAM Identity Governance Suite** is structured around **Clean Architecture** and **Domain-Driven Design (DDD)** principles, separating corporate identity governance, access elevation lifecycle, dynamic policy evaluation, and forensic audit trails into distinct boundaries.

```
+-----------------------------------------------------------------------------------+
|                                 CLIENT APPLICATIONS                               |
|        (React Admin Console / Mobile CIAM App / External Microservices / SCIM)    |
+-----------------------------------------+-----------------------------------------+
                                          | JSON over HTTPS (X-Request-ID, Bearer JWT)
                                          v
+-----------------------------------------------------------------------------------+
|                             API / TRANSPORT LAYER                                 |
|  - Fiber v2 HTTP Engine           - CORS & Security Headers Middleware            |
|  - Distributed Sliding RateLimit  - JWT & RBAC/ABAC Interceptors                  |
|  - Swagger 3.0 / OpenAPI Docs     - Health & Prometheus Metrics Exporters         |
+-----------------------------------------+-----------------------------------------+
                                          | Transport Agnostic DTOs
                                          v
+-----------------------------------------------------------------------------------+
|                            APPLICATION / USECASE LAYER                            |
|  - Auth & MFA Usecase             - Role & Permission Usecase                     |
|  - Access Request State Machine   - Policy Evaluation Engine (CEL / ABAC)         |
|  - KYC Compliance Usecase         - Tamper-Proof Audit Logger                     |
|  - Unit of Work (Transaction Mgr) - Background JIT Expiration Daemon              |
+-----------------------------------------+-----------------------------------------+
                                          | Domain Entities & Repository Ports
                                          v
+-----------------------------------------------------------------------------------+
|                        PERSISTENCE & INFRASTRUCTURE ADAPTERS                      |
|  - MySQL 8.0+ Connection Pool     - Redis Cache & Singleflight Manager            |
|  - S3 / MinIO Object Storage      - Asynchronous Message Queue (Asynq / Streams)  |
+-----------------------------------------------------------------------------------+
```

---

## 2. Database Table Design (Data Model & ERD)

### 2.1 Entity Relationship Diagram (ERD)

```mermaid
erDiagram
    IAM_USERS ||--o{ USER_ROLES : "assigned"
    IAM_USERS ||--o{ USER_SESSIONS : "owns"
    IAM_USERS ||--o{ ACCESS_REQUESTS : "initiates"
    IAM_USERS ||--o{ KYC_VERIFICATIONS : "undergoes"
    IAM_USERS ||--o{ AUDIT_LOGS : "acts_as_actor"

    ROLES ||--o{ USER_ROLES : "granted_via"
    ROLES ||--o{ ROLE_PERMISSIONS : "contains"
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "mapped_to"

    ACCESS_REQUESTS ||--o{ ACCESS_REQUEST_APPROVALS : "reviewed_by"
    ROLES ||--o{ ACCESS_REQUESTS : "requested_role"

    KYC_VERIFICATIONS ||--o{ KYC_DOCUMENTS : "includes"

    NOTIFICATION_RULES ||--o{ NOTIFICATIONS : "triggers"
    IAM_USERS ||--o{ NOTIFICATIONS : "receives"

    IAM_USERS {
        varchar(50) id PK
        varchar(100) name
        varchar(50) username UK
        varchar(100) email UK
        varchar(255) password_hash
        varchar(30) phone
        varchar(50) role
        varchar(50) status
        varchar(50) kyc_status
        varchar(100) department
        int risk_score
        boolean mfa_enabled
        varchar(255) mfa_secret
        varchar(30) user_type
        varchar(50) tenant_id
        boolean is_verified
        int failed_attempts
        timestamp locked_until
        timestamp created_at
        timestamp updated_at
    }

    ROLES {
        varchar(50) id PK
        varchar(50) name UK
        varchar(100) display_name
        text description
        boolean is_system
        varchar(50) tenant_id
        timestamp created_at
        timestamp updated_at
    }

    PERMISSIONS {
        varchar(50) id PK
        varchar(100) code UK
        varchar(100) resource
        varchar(50) action
        text description
        timestamp created_at
    }

    ROLE_PERMISSIONS {
        varchar(50) role_id PK,FK
        varchar(50) permission_id PK,FK
        timestamp assigned_at
    }

    USER_ROLES {
        varchar(50) id PK
        varchar(50) user_id FK
        varchar(50) role_id FK
        varchar(50) tenant_id
        timestamp expires_at "Nullable (JIT/Temporary)"
        varchar(50) assigned_by
        timestamp created_at
    }

    USER_SESSIONS {
        varchar(50) id PK
        varchar(50) user_id FK
        varchar(255) refresh_token_hash UK
        varchar(100) device_name
        varchar(45) ip_address
        varchar(100) location
        timestamp expires_at
        boolean is_revoked
        timestamp created_at
        timestamp last_active_at
    }

    ACCESS_REQUESTS {
        varchar(50) id PK
        varchar(50) user_id FK
        varchar(50) role_id FK
        text reason
        int duration_hours "JIT duration"
        varchar(30) status "pending|approved|rejected|expired|revoked"
        varchar(50) current_step
        timestamp requested_at
        timestamp expires_at
    }

    ACCESS_REQUEST_APPROVALS {
        varchar(50) id PK
        varchar(50) request_id FK
        varchar(50) approver_id FK
        varchar(30) step_name
        varchar(30) decision "approved|rejected"
        text note
        timestamp reviewed_at
    }

    IAM_POLICIES {
        varchar(50) id PK
        varchar(100) name
        text description
        varchar(30) effect "allow|deny"
        varchar(100) resource_pattern
        varchar(50) action_pattern
        text cel_expression
        int priority
        boolean is_active
        varchar(50) tenant_id
        timestamp created_at
        timestamp updated_at
    }

    KYC_VERIFICATIONS {
        varchar(50) id PK
        varchar(50) user_id FK
        varchar(30) status "Pending|Verified|Failed|Suspicious"
        int confidence_score
        varchar(50) reviewer_id
        text reviewer_note
        timestamp submitted_at
        timestamp reviewed_at
    }

    KYC_DOCUMENTS {
        varchar(50) id PK
        varchar(50) verification_id FK
        varchar(50) doc_type "KTP|PASSPORT|SELFIE"
        varchar(255) s3_key
        varchar(255) file_name
        varchar(100) mime_type
        bigint file_size
        varchar(64) sha256_hash
        timestamp created_at
    }

    AUDIT_LOGS {
        varchar(50) id PK
        varchar(50) actor_id
        varchar(50) actor_username
        varchar(100) action
        varchar(100) target_resource
        varchar(30) severity "Low|Medium|High|Critical"
        json request_payload
        varchar(45) ip_address
        varchar(64) previous_hash
        varchar(64) current_hash
        timestamp created_at
    }

    NOTIFICATION_RULES {
        varchar(50) id PK
        varchar(100) event_name UK
        varchar(30) severity
        varchar(30) channel "EMAIL|SMS|WEBHOOK"
        text recipient_template
        boolean is_active
        timestamp created_at
    }

    NOTIFICATIONS {
        varchar(50) id PK
        varchar(50) user_id FK
        varchar(100) title
        text message
        varchar(30) channel
        varchar(30) status "QUEUED|SENT|FAILED"
        timestamp read_at
        timestamp created_at
    }
```

---

### 2.2 Data Dictionary & Table Specifications

#### 1. `iam_users` (Subject Principals Directory)
Stores all internal workforce identities and external customer accounts.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR(50)` | `PRIMARY KEY` | Unique ID format: `usr-{ulid/uuid}` |
| `name` | `VARCHAR(100)` | `NOT NULL` | Full legal or corporate name |
| `username` | `VARCHAR(50)` | `NOT NULL, UNIQUE` | Directory/AD username |
| `email` | `VARCHAR(100)` | `NOT NULL, UNIQUE` | Unique email address |
| `password_hash`| `VARCHAR(255)` | `NOT NULL` | Argon2id or Bcrypt ($2a$12) password hash |
| `phone` | `VARCHAR(30)` | `NULL` | International E.164 phone number |
| `role` | `VARCHAR(50)` | `NOT NULL` | Primary displayed role (e.g. Administrator, Security Officer) |
| `status` | `VARCHAR(50)` | `NOT NULL, DEFAULT 'Active'` | `Active`, `Banned`, `Suspended`, `Deactivated` |
| `kyc_status` | `VARCHAR(50)` | `NOT NULL, DEFAULT 'Pending'`| `Pending`, `Verified`, `Failed`, `Suspicious` |
| `department` | `VARCHAR(100)` | `NOT NULL` | Security Operations, Engineering, Legal, Finance |
| `risk_score` | `INT` | `DEFAULT 0` | Threat score metric (0 to 100) |
| `mfa_enabled` | `BOOLEAN` | `DEFAULT FALSE` | Flag indicating active TOTP/2FA |
| `mfa_secret` | `VARCHAR(255)` | `NULL` | Encrypted TOTP secret key |
| `user_type` | `VARCHAR(30)` | `DEFAULT 'workforce'` | `workforce` (internal employee) or `customer` (CIAM) |
| `tenant_id` | `VARCHAR(50)` | `DEFAULT 'default'` | Multi-tenancy isolation key |
| `is_verified` | `BOOLEAN` | `DEFAULT FALSE` | Email/Phone verification status |
| `failed_attempts`| `INT` | `DEFAULT 0` | Consecutive failed login counter |
| `locked_until`| `TIMESTAMP` | `NULL` | Lockout expiration timestamp for brute-force defense |
| `created_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Enrollment time |
| `updated_at` | `TIMESTAMP` | `ON UPDATE CURRENT_TIMESTAMP`| Last modification time |

* **Indexes**:
  * `idx_users_email` on (`email`)
  * `idx_users_role_status` on (`role`, `status`)
  * `idx_users_tenant_dept` on (`tenant_id`, `department`)

---

#### 2. `roles` & `permissions` & `role_permissions`
Defines the enterprise granular authorization registry.

```sql
-- Roles Table
CREATE TABLE IF NOT EXISTS roles (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(50) NOT NULL UNIQUE,
    display_name VARCHAR(100) NOT NULL,
    description TEXT,
    is_system BOOLEAN DEFAULT FALSE,
    tenant_id VARCHAR(50) DEFAULT 'default',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_roles_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Permissions Table
CREATE TABLE IF NOT EXISTS permissions (
    id VARCHAR(50) PRIMARY KEY,
    code VARCHAR(100) NOT NULL UNIQUE,
    resource VARCHAR(100) NOT NULL,
    action VARCHAR(50) NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_perm_resource_action (resource, action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Role to Permissions Mapping
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id VARCHAR(50) NOT NULL,
    permission_id VARCHAR(50) NOT NULL,
    assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

---

#### 3. `user_roles` (Multi-Role & JIT Time-Bound Grants)

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR(50)` | `PRIMARY KEY` | Grant UUID |
| `user_id` | `VARCHAR(50)` | `NOT NULL, FK -> iam_users(id)` | Recipient user |
| `role_id` | `VARCHAR(50)` | `NOT NULL, FK -> roles(id)` | Assigned role |
| `tenant_id` | `VARCHAR(50)` | `DEFAULT 'default'` | Scope of authority |
| `expires_at` | `TIMESTAMP` | `NULL` | Expiration for JIT/Temporary privilege elevation |
| `assigned_by`| `VARCHAR(50)` | `NOT NULL` | Actor/Approver who authorized the assignment |
| `created_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Timestamp of grant |

* **Indexes**:
  * `idx_user_roles_user` on (`user_id`, `expires_at`)
  * `idx_user_roles_role` on (`role_id`)

---

#### 4. `user_sessions` (Active Session State & Token Rotation)

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR(50)` | `PRIMARY KEY` | Session ID (`sess-{ulid}`) |
| `user_id` | `VARCHAR(50)` | `NOT NULL, FK -> iam_users(id)` | Target user |
| `refresh_token_hash` | `VARCHAR(255)` | `NOT NULL, UNIQUE` | SHA256 hash of refresh token |
| `device_name` | `VARCHAR(100)` | `NOT NULL` | E.g. "MacBook Pro - Chrome 124" |
| `ip_address` | `VARCHAR(45)` | `NOT NULL` | IPv4 / IPv6 client address |
| `location` | `VARCHAR(100)` | `NULL` | GeoIP city/country info |
| `expires_at` | `TIMESTAMP` | `NOT NULL` | Session expiry time |
| `is_revoked` | `BOOLEAN` | `DEFAULT FALSE` | Revocation status on logout/anomaly |
| `created_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Login time |
| `last_active_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Heartbeat timestamp |

---

#### 5. `access_requests` & `access_request_approvals` (Governance Workflow)

```sql
CREATE TABLE IF NOT EXISTS access_requests (
    id VARCHAR(50) PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    role_id VARCHAR(50) NOT NULL,
    reason TEXT NOT NULL,
    duration_hours INT DEFAULT 24,
    status VARCHAR(30) DEFAULT 'pending',
    current_step VARCHAR(50) DEFAULT 'manager_approval',
    requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    INDEX idx_ar_status_user (status, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS access_request_approvals (
    id VARCHAR(50) PRIMARY KEY,
    request_id VARCHAR(50) NOT NULL,
    approver_id VARCHAR(50) NOT NULL,
    step_name VARCHAR(50) NOT NULL,
    decision VARCHAR(30) NOT NULL,
    note TEXT,
    reviewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (request_id) REFERENCES access_requests(id) ON DELETE CASCADE,
    FOREIGN KEY (approver_id) REFERENCES iam_users(id) ON DELETE RESTRICT,
    INDEX idx_approvals_request (request_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

---

#### 6. `audit_logs` (Tamper-Proof Chained Log Schema)

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR(50)` | `PRIMARY KEY` | Event UUID (`log-{ulid}`) |
| `actor_id` | `VARCHAR(50)` | `NOT NULL` | User ID of operator |
| `actor_username` | `VARCHAR(50)` | `NOT NULL` | Operator username |
| `action` | `VARCHAR(100)` | `NOT NULL` | E.g. `USER_ENROLLED`, `ROLE_ELEVATED` |
| `target_resource` | `VARCHAR(100)` | `NOT NULL` | Identifier of affected resource |
| `severity` | `VARCHAR(30)` | `NOT NULL` | `Low`, `Medium`, `High`, `Critical` |
| `request_payload` | `JSON` | `NULL` | Contextual diff / payload metadata |
| `ip_address` | `VARCHAR(45)` | `NOT NULL` | Caller IP |
| `previous_hash` | `VARCHAR(64)` | `NOT NULL` | SHA256 of the prior log entry |
| `current_hash` | `VARCHAR(64)` | `NOT NULL` | HMAC-SHA256(`secret`, fields + `previous_hash`) |
| `created_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Immutable event time |

* **Indexes**:
  * `idx_audit_severity_time` on (`severity`, `created_at` DESC)
  * `idx_audit_actor` on (`actor_id`)

---

## 3. Activity Diagrams (UML Business & System Swimlanes)

### 3.1 Flow 1: Authentication, Brute-Force Check & TOTP MFA Verification

```plantuml
@startuml
|User / Client|
start
:Submit Email & Password;

|IAM System (Backend)|
:Fetch User Record by Email;
if (User Found?) then (No)
  :Log Failed Audit Event;
  |User / Client|
  :Return HTTP 401 "Invalid Credentials";
  stop
else (Yes)
  |IAM System (Backend)|
  if (Account Locked?) then (Yes)
    |User / Client|
    :Return HTTP 423 "Account Locked Due to Failed Attempts";
    stop
  else (No)
    :Verify Password Hash (Argon2id/Bcrypt);
    if (Password Valid?) then (No)
      :Increment Failed Attempts;
      if (Failed Attempts >= 5) then (Yes)
        :Set locked_until = NOW() + 30 Mins;
      endif
      |User / Client|
      :Return HTTP 401 "Invalid Credentials";
      stop
    else (Yes)
      :Reset Failed Attempts to 0;
      if (mfa_enabled == true?) then (Yes)
        :Generate Temporary MFA Ticket;
        |User / Client|
        :Prompt for 6-digit TOTP Code;
        :Submit TOTP Code + Ticket;
        |IAM System (Backend)|
        :Verify TOTP Code (RFC 6238);
        if (Code Valid?) then (No)
          |User / Client|
          :Return HTTP 401 "Invalid MFA Code";
          stop
        endif
      endif
      
      |IAM System (Backend)|
      :Create User Session in DB & Redis;
      :Generate JWT Access Token (15m) + Refresh Token (7d);
      :Record Audit Log (Severity: Low);
      |User / Client|
      :Return HTTP 200 with Access Token & User Profile;
      stop
    endif
  endif
endif
@enduml
```

---

### 3.2 Flow 2: Access Request & Multi-Level Governance Approval

```plantuml
@startuml
|Requester|
start
:Submit Access Request (Role ID, Reason, Duration Hours);

|IAM Governance Engine|
:Validate Requester Eligibility;
:Create Access Request with Status "pending";
:Record Audit Log (Action: "ACCESS_REQUEST_SUBMITTED");
:Trigger Notification to Department Manager;

|Department Manager|
:Review Access Request via IAM Console;
if (Decision) then (Reject)
  :Submit Rejection Note;
  |IAM Governance Engine|
  :Update Status to "rejected";
  :Notify Requester of Rejection;
  stop
else (Approve)
  :Submit Approval Note;
  |IAM Governance Engine|
  :Update Step to "security_officer_review";
  :Trigger Notification to Security Officer;
endif

|Security Officer|
:Evaluate Risk Score & Separation of Duties (SoD);
if (Decision) then (Reject)
  :Submit Security Rejection;
  |IAM Governance Engine|
  :Update Status to "rejected";
  :Notify Requester;
  stop
else (Approve)
  :Submit Final Approval;
  |IAM Governance Engine|
  :Start Transaction (Unit of Work);
  :Update Access Request Status to "approved";
  :Insert into `user_roles` with `expires_at = NOW() + Duration`;
  :Record Critical Audit Log ("PRIVILEGE_ELEVATION_GRANTED");
  :Commit Transaction;
  :Notify Requester of Activated Access;
  |Requester|
  :Receive Role Privileges;
  stop
endif
@enduml
```

---

### 3.3 Flow 3: Dynamic ABAC / CEL Policy Evaluation

```plantuml
@startuml
|Client Service|
start
:Send Policy Evaluation Request (UserID, Resource, Action, Context);

|IAM Policy Engine|
:Query Active Policies for Resource from Redis Cache;
if (Cache Hit?) then (No)
  :Load Policies from Database;
  :Populate Redis Cache (TTL 5m);
endif

:Evaluate User Attributes & Roles;
:Evaluate Environment Attributes (Time, IP, Risk Score);
:Execute Google CEL Expression for Each Policy Rule;

if (Explicit Deny Matched?) then (Yes)
  :Set Decision = "DENY";
  :Record Audit Metric;
  |Client Service|
  :Return Decision: "DENY" with Violated Policy ID;
  stop
else (No)
  if (Allow Rule Matched?) then (Yes)
    :Set Decision = "ALLOW";
    |Client Service|
    :Return Decision: "ALLOW";
    stop
  else (No Default Match)
    :Set Decision = "DENY" (Default Zero-Trust);
    |Client Service|
    :Return Decision: "DENY";
    stop
  endif
endif
@enduml
```

---

## 4. Sequence Diagrams (Clean Architecture Layers)

### 4.1 Diagram 1: `POST /api/v1/auth/login` (Authentication Flow)

> **Narrative Flow Summary:**  
> 1. **Request Dispatch:** Client sends credentials `{"email": "...", "password": "..."}` with `X-Request-ID`.  
> 2. **Rate Limiting & Validation:** Middleware verifies rate limits, and `AuthHandler` validates DTO payloads.  
> 3. **Account Integrity & Hash Check:** `AuthUsecase` queries `UserRepository`, verifies lockout status, and performs constant-time Argon2id hash comparison.  
> 4. **Session & Token Generation:** Upon credential match, `AuthUsecase` stores a new session and refresh token hash, emitting an event to `AuditRepository`.  
> 5. **Standardized Response:** Returns HTTP 200 with standard response envelope including `requestId` and camelCase user DTO.

```plantuml
@startuml
autonumber
actor Client as C
box "HTTP Transport Layer" #AliceBlue
participant "RateLimiter" as RL
participant "AuthHandler" as H
end box

box "Business Layer" #Lavender
participant "AuthUsecase" as U
end box

box "Persistence & Infrastructure" #MintCream
participant "UserRepository" as UR
participant "SessionRepository" as SR
participant "AuditRepository" as AR
participant "RedisCache" as RC
database "MySQL" as DB
end box

C -> RL : POST /api/v1/auth/login (email, password)
activate RL
RL -> H : Forward Request
activate H

H -> H : Validate LoginRequestDTO
alt DTO Validation Failed
  H --> C : HTTP 400 Bad Request (Errors Array, RequestID)
end

H -> U : Login(ctx, email, password)
activate U

U -> UR : GetByEmail(ctx, email)
activate UR
UR -> DB : SELECT * FROM iam_users WHERE email = ?
DB --> UR : User Entity
UR --> U : User Entity
deactivate UR

alt User Not Found OR Locked
  U --> H : errs.ErrUnauthorized / errs.ErrAccountLocked
  H --> C : HTTP 401 / HTTP 423 Error Envelope
end

U -> U : CompareHashAndPassword(password, user.PasswordHash)
alt Password Invalid
  U -> UR : IncrementFailedAttempts(ctx, user.ID)
  U --> H : errs.ErrUnauthorized
  H --> C : HTTP 401 Unauthorized
end

U -> SR : CreateSession(ctx, sessionEntity)
activate SR
SR -> DB : INSERT INTO user_sessions (...)
SR -> RC : SET session:{id} (TTL 7d)
SR --> U : Session Created
deactivate SR

U -> U : GenerateJWT(user.ID, user.Role)
U -> AR : Store(ctx, auditLogEntity)
activate AR
AR -> DB : INSERT INTO audit_logs (...)
AR --> U : Ack
deactivate AR

U --> H : LoginResponseDTO (AccessToken, RefreshToken, User)
deactivate U

H --> C : HTTP 200 OK (Code "00", Message "Success", Data, Meta)
deactivate H
deactivate RL
@enduml
```

---

### 4.2 Diagram 2: `POST /api/v1/access-requests/{id}/approve` (Transactional Approval via Unit of Work)

> **Narrative Flow Summary:**  
> 1. **Authentication & RBAC:** Verifies the caller holds the `Administrator` or `Security Officer` role.  
> 2. **Transaction Initiation:** `ARUsecase` initiates an atomic transaction using the `UnitOfWork` manager.  
> 3. **State Mutation:** Updates the request state to `approved`, inserts an active grant into `user_roles` with `expires_at`, and writes a critical audit trail record.  
> 4. **Atomic Commit & Cache Invalidation:** Commits SQL transaction and invalidates the user's cached permission set in Redis.

```plantuml
@startuml
autonumber
actor Approver as A
box "HTTP Transport Layer" #AliceBlue
participant "JWT & RBAC Middleware" as MW
participant "ARHandler" as H
end box

box "Business Layer" #Lavender
participant "ARUsecase" as U
participant "UnitOfWork" as UoW
end box

box "Persistence & Infrastructure" #MintCream
participant "ARRepository" as ARR
participant "UserRoleRepository" as URR
participant "AuditRepository" as AR
participant "RedisCache" as RC
database "MySQL" as DB
end box

A -> MW : POST /api/v1/access-requests/req-881/approve (Note: "Approved for audit")
activate MW
MW -> H : Context with Claims (ApproverID)
activate H

H -> U : ApproveRequest(ctx, "req-881", approverID, note)
activate U

U -> UoW : Execute(ctx, func(txCtx) error { ... })
activate UoW

UoW -> DB : BEGIN TRANSACTION
DB --> UoW : Tx Started

UoW -> ARR : GetByID(txCtx, "req-881")
ARR -> DB : SELECT * FROM access_requests WHERE id = ? FOR UPDATE
DB --> ARR : Request Record
ARR --> UoW : AccessRequest Entity

UoW -> ARR : UpdateStatus(txCtx, "req-881", "approved")
ARR -> DB : UPDATE access_requests SET status = 'approved' WHERE id = ?

UoW -> URR : AssignRole(txCtx, UserRoleGrant)
URR -> DB : INSERT INTO user_roles (id, user_id, role_id, expires_at, ...) VALUES (...)

UoW -> AR : Store(txCtx, CriticalAuditLog)
AR -> DB : INSERT INTO audit_logs (...)

UoW -> DB : COMMIT TRANSACTION
DB --> UoW : Tx Committed
deactivate UoW

U -> RC : DEL cache:user_perms:{user_id}
RC --> U : Key Evicted

U --> H : AccessRequestDTO (Status: "approved")
deactivate U

H --> A : HTTP 200 OK (Code "00", Message "Request approved and role provisioned")
deactivate H
deactivate MW
@enduml
```

---

### 4.3 Diagram 3: `POST /api/v1/policies/evaluate` (ABAC Policy Evaluation with Singleflight Caching)

```plantuml
@startuml
autonumber
actor Service as S
box "HTTP Transport Layer" #AliceBlue
participant "PolicyHandler" as H
end box

box "Business Layer" #Lavender
participant "PolicyUsecase" as U
participant "SingleflightGroup" as SF
participant "CELEngine" as CEL
end box

box "Persistence & Cache" #MintCream
participant "RedisCache" as RC
participant "PolicyRepository" as PR
database "MySQL" as DB
end box

S -> H : POST /api/v1/policies/evaluate (Subject, Resource, Action, Environment)
activate H
H -> U : Evaluate(ctx, evalRequest)
activate U

U -> RC : GET policies:resource:{resource_type}
activate RC
RC --> U : Cache Miss / Nil
deactivate RC

U -> SF : Do("fetch_policies_" + resource_type, func() { ... })
activate SF
SF -> PR : ListByResource(ctx, resource_type)
activate PR
PR -> DB : SELECT * FROM iam_policies WHERE resource_pattern = ? AND is_active = TRUE
DB --> PR : Active Policies List
PR --> SF : Active Policies List
deactivate PR
SF -> RC : SETEX policies:resource:{resource_type} 300 (JSON payload)
SF --> U : Policies List
deactivate SF

U -> CEL : Compile & Evaluate Expressions(Policies, EvalContext)
activate CEL
CEL --> U : Decision: "ALLOW", MatchedRule: "pol-012"
deactivate CEL

U --> H : PolicyEvaluationDTO (Decision: "allow", RuleID: "pol-012")
deactivate U
H --> S : HTTP 200 OK (Code "00", Data: { "decision": "allow" })
deactivate H
@enduml
```

---

### 4.4 Diagram 4: `POST /api/v1/users/{id}/kyc` (Presigned S3 Document Upload Flow)

```plantuml
@startuml
autonumber
actor "User Client" as C
box "API Layer" #AliceBlue
participant "KYCHandler" as H
end box

box "Usecase Layer" #Lavender
participant "KYCUsecase" as U
end box

box "Adapters & Storage" #MintCream
participant "S3StorageClient" as S3
participant "KYCRepository" as R
database "MySQL" as DB
end box

C -> H : POST /api/v1/users/usr-100/kyc (DocType: "KTP", FileName: "id_card.jpg")
activate H
H -> U : InitiateUpload(ctx, "usr-100", docType, fileName)
activate U

U -> S3 : GeneratePresignedPutURL(ctx, "kyc/usr-100/id_card.jpg", 15 * time.Minute)
activate S3
S3 --> U : PresignedUploadURL & S3Key
deactivate S3

U -> R : SavePendingVerification(ctx, KYCVerificationEntity)
activate R
R -> DB : INSERT INTO kyc_verifications & kyc_documents (...)
R --> U : Verification ID
deactivate R

U --> H : UploadIntentDTO (PresignedURL, UploadToken, VerificationID)
deactivate U
H --> C : HTTP 200 OK with Presigned S3 Upload URL
deactivate H

C -> S3 : PUT Binary File directly to Presigned URL (AES256 Server-side Encrypted)
activate S3
S3 --> C : HTTP 200 Upload Completed
deactivate S3

C -> H : POST /api/v1/users/usr-100/kyc/complete (VerificationID, FileSHA256)
activate H
H -> U : FinalizeSubmission(ctx, verificationID, sha256)
activate U
U -> R : UpdateStatus(ctx, verificationID, "PendingReview")
R -> DB : UPDATE kyc_verifications SET status = 'Pending'
U --> H : Success
deactivate U
H --> C : HTTP 200 OK (Status: "Pending Verification")
deactivate H
@enduml
```

---

### 4.5 Diagram 5: Cryptographic Tamper-Proof Audit Logging (Merkle / HMAC Hash Chaining)

```plantuml
@startuml
autonumber
box "Application Core" #Lavender
participant "Business Usecase" as U
participant "AuditService" as AS
end box

box "Data & Cryptography" #MintCream
participant "AuditRepository" as AR
participant "HMACEngine" as CRYPTO
database "MySQL" as DB
end box

U -> AS : RecordLog(actor, action, target, severity, payload)
activate AS

AS -> AR : GetLatestLogHash(ctx)
activate AR
AR -> DB : SELECT current_hash FROM audit_logs ORDER BY created_at DESC LIMIT 1
DB --> AR : LatestHash (e.g. "0a9f81...")
AR --> AS : LatestHash
deactivate AR

AS -> CRYPTO : ComputeHMAC(SecretKey, ID + Timestamp + Actor + Action + Target + Severity + LatestHash)
activate CRYPTO
CRYPTO --> AS : NewCurrentHash (e.g. "7c3b12...")
deactivate CRYPTO

AS -> AR : Store(ctx, AuditLogEntity{prevHash: LatestHash, currentHash: NewCurrentHash})
activate AR
AR -> DB : INSERT INTO audit_logs (id, actor_id, action, target, severity, previous_hash, current_hash, ...) VALUES (...)
DB --> AR : Row Inserted
AR --> AS : Ack
deactivate AR

AS --> U : Audit Recorded
deactivate AS
@enduml
```

---

## 5. Security & Architectural Controls

1. **Defense-in-Depth Authentication**:
   - Argon2id with recommended parameters: memory $64\,\text{MB}$, iterations $t=3$, parallelism $p=4$.
   - Refresh token rotation (RTR) invalidates token families upon detecting reuse of an expired/compromised token.
2. **ACID Transaction Boundary**:
   - All multi-table updates execute through `UnitOfWork` ensuring zero database locks or partial writes during failures.
3. **Forensic Immutability**:
   - Audit logs employ cryptographic HMAC chaining ensuring detection if any record is updated or deleted from MySQL.
4. **Cache Stampede Prevention**:
   - All cache lookups for policy engines and directory lookups utilize `singleflight.Group` to protect MySQL connection pools from thundering herd events.
