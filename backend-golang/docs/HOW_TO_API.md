# FolksArt IAM Backend — How-To Guide, Frontend Integration, & API Collections

Panduan menjalankan layanan **FolksArt IAM Governance Suite (`backend-golang`)** serta referensi integrasi **Frontend**, **Swagger/OpenAPI**, **Postman**, dan **Insomnia**.

---

## 1. Prasyarat Infrastruktur Lokal

1. **Go** `1.26+`
2. **MySQL** `8.0+` / `8.4` (`InnoDB`, `utf8mb4_0900_ai_ci`)
3. **2 Instance / Database Redis 7+** (sesuai `ADR-004`):
   - **Redis Session & Control Store** (`maxmemory-policy noeviction`, default `127.0.0.1:6379`)
   - **Redis AuthZ Cache** (`maxmemory-policy allkeys-lru`, default `127.0.0.1:6380`)

> **Tip Lokal:** Jika hanya menjalankan satu server Redis saat pengembangan, arahkan `REDIS_AUTHZ_ADDR=127.0.0.1:6379` dengan `REDIS_AUTHZ_DB=1` di `.env` (produksi tetap wajib dua klaster terpisah).

---

## 2. Konfigurasi, Migrasi (`000001..000007`), Seeding, & Menjalankan Server

Salin contoh konfigurasi dan sesuaikan nilainya di direktori `backend-golang/`:

```bash
cd backend-golang
cp .env.example .env
```

```bash
# Buat database (jika belum ada)
mysql -h127.0.0.1 -P3306 -uroot -e "CREATE DATABASE IF NOT EXISTS folksart_iam CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"

# Jalankan migrasi skema fisik (000001 s.d. 000007)
go run . migrate up

# Isi data baseline idempoten (tenant folksart_consumer, 36 permissions, 10 roles, SoD rules)
go run . seed

# Jalankan HTTP API server (default PORT=8080)
go run . serve
```

Endpoint dokumentasi & observability:
- Liveness: `GET http://localhost:8080/health/live` (alias `/api/v1/health/live`)
- Readiness: `GET http://localhost:8080/health/ready` (alias `/api/v1/health/ready`)
- Prometheus Metrics: `GET http://localhost:8080/metrics`
- **Swagger UI:** `GET http://localhost:8080/swagger/index.html`
- **Swagger / OpenAPI JSON:** `GET http://localhost:8080/swagger/doc.json` ([swagger.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/swagger.json), [swagger.yaml](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/swagger.yaml))

---

## 3. Impor Koleksi Postman, Insomnia, & OpenAPI Client Lain

1. **Postman (v2.1.0):** Import file [postman_collection.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/postman_collection.json) (`71` request, 8 folder, variabel siap pakai `root_url`, `base_url`, `access_token`, `refresh_token`, `device_id`, `idempotency_key`, dll.).
2. **Insomnia (v4):** Import file [insomnia_collection.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/insomnia_collection.json) dan pilih **Base Environment**.
3. **OpenAPI / Codegen (Frontend TypeScript / Orval / OpenAPI Generator):** Gunakan [swagger.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/swagger.json) atau endpoint live `http://localhost:8080/swagger/doc.json`.

---

## 4. Kontrak Singkat untuk Integrasi Frontend

- **Envelope JSON Standar:**
  - Sukses: `{ "code": "OK", "message": "...", "data": ..., "meta": { ... }, "requestId": "..." }`
  - Error: `{ "code": "ERROR_CODE", "message": "...", "requestId": "..." }` (`VALIDATION_ERROR`, `UNAUTHORIZED`, `TOKEN_REUSE_DETECTED`, `FORBIDDEN`, `STEP_UP_MFA_REQUIRED`, `COOLING_OFF_ACTIVE`, `MAX_DEVICES_REACHED`, `SOD_VIOLATION`, `REQUEST_ALREADY_FINALIZED`, `ACCOUNT_LOCKED`, `RATE_LIMITED`, `SERVICE_UNAVAILABLE`).
- **Header Penting dari Frontend:**
  - `Authorization: Bearer <fat_v1_...>` pada seluruh endpoint terproteksi (`fat_v1_lim_...` hanya untuk `GET /sessions` dan `DELETE /sessions/{session_id}`).
  - `X-Device-Id`: UUID perangkat persisten pada alur Auth/Sesi Customer (login, register, verify, refresh).
  - `Idempotency-Key`: wajib UUID unik pada `POST /api/v1/access-requests/{id}/approve` & `/reject`, serta disarankan pada `POST /api/v1/auth/register/verify` (replay terenkripsi 30s) & `POST|PATCH /users/{id}/kyc`.
- **Aturan Keamanan Penting (Berlaku Penuh di `production` & `development`):**
  - Seluruh endpoint governance, direktori, audit, notifikasi, dan laporan berada pada path `/api/v1` standar dan terisolasi per `tenant_id` aktor.
  - **Audit Log bersifat internal-only untuk penulisan:** Endpoint input bebas `POST /api/v1/audit-logs` sudah **dihapus** (`GET /api/v1/audit-logs` & `POST /api/v1/audit-logs/sign` memerlukan `audit:log:read`).
  - **Pembaruan Status KYC:** Tidak dapat dilakukan via `PATCH /api/v1/users/{id}` (ditolak `403 FORBIDDEN`); wajib lewat `PATCH /api/v1/users/{id}/kyc` dengan `kyc:verification:decide_l1`.

---

## 5. Peta Endpoint & Izin RBAC Utama

- **Customer CIAM Auth:** `/auth/register`, `/auth/register/verify`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me`, `/sessions`, `/sessions/{session_id}`, `/auth/password/forgot|reset|change`, `/auth/mfa/enroll|verify`, `/auth/contact/change/request|verify`
- **Workforce OIDC SSO:** `GET /auth/sso/{provider}/authorize`, `POST /auth/sso/{provider}/callback`
- **Tenants:** `POST|GET|DELETE /tenants` (`tenant:killswitch:execute` + Step-Up MFA <5m untuk `DELETE`), `GET|PATCH /tenants/{tid}`, `PUT /tenants/{tid}/security-policy`, `PUT /tenants/{tid}/idp-configs` (`tenant:policy:manage`)
- **Internal Introspection & Service Clients:** `POST /internal/introspect`, `GET /internal/.well-known/jwks.json`, `CRUD /internal/service-clients`, `/rotate-secret`, `/revoke` (`iam:service_client:read|manage`)
- **Directory Users:** `GET /users`, `GET /users/{id}` (`iam:member:read`), `POST /users`, `PATCH /users/{id}`, `DELETE /users/{id}` (`iam:member:manage`; plus `rbac:role:assign` jika `role` diisi saat enroll)
- **Roles & Permissions:** `GET /roles`, `GET /roles/{id}`, `GET /permissions` (`rbac:role:read`), `POST|PATCH|DELETE /roles*` (`rbac:role:manage`), `POST /roles/assign/{id}` (`rbac:role:assign`)
- **KYC Metadata/Review Dasar:** `GET|POST /users/{id}/kyc` (`ciam:kyc:submit` self atau `kyc:verification:read`), `PATCH /users/{id}/kyc` (`kyc:verification:decide_l1`)
- **JIT Access Requests Dasar:** `GET|POST /access-requests`, `POST /access-requests/{id}/approve|reject` (`iga:request:approve_l1` / `iga:request:approve_l2` + Step-Up MFA <5m untuk role privileged)
- **Policies:** `GET|POST /policies`, `PATCH|DELETE /policies/{id}`, `POST /policies/evaluate` (`authz:policy:read|manage`)
- **Audit Logs:** `GET /audit-logs`, `POST /audit-logs/sign` (`audit:log:read`)
- **Notifications & Rules:** `GET|POST /notification-rules` (`tenant:policy:manage`), `GET /notifications`, `PATCH /notifications/{id}/read` (self-only)
- **Reports:** `GET /reports/access-summary`, `GET /reports/risk-score-trend` (`audit:report:export`)
