# FolksArt IAM Backend — How-To Guide & API Collection Reference

Panduan lengkap menjalankan layanan **FolksArt IAM Governance Suite (`backend-golang`)** secara lokal serta cara menggunakan koleksi API **Insomnia** ([insomnia_collection.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/insomnia_collection.json)).

---

## 1. Prasyarat Infrastruktur Lokal

1. **Go** `1.22+`
2. **MySQL** `8.0+` (InnoDB, `utf8mb4_0900_ai_ci`)
3. **2 Instance / Database Redis 7+** (sesuai `ADR-004`):
   - **Redis Session & Control Store** (`maxmemory-policy noeviction`, default `127.0.0.1:6379`)
   - **Redis AuthZ Cache** (`maxmemory-policy allkeys-lru`, default `127.0.0.1:6380`)

> **Tip Lokal:** Jika hanya menjalankan satu server Redis saat pengembangan, arahkan `REDIS_AUTHZ_ADDR=127.0.0.1:6379` dengan `REDIS_AUTHZ_DB=1` di `.env` (produksi tetap wajib dua klaster terpisah).

---

## 2. Konfigurasi, Migrasi, Seeding, & Menjalankan Server

Salin contoh konfigurasi dan sesuaikan nilainya di direktori `backend-golang/`:

```bash
cd backend-golang
cp .env.example .env
```

### 2.1 Buat Database & Jalankan Migrasi (`golang-migrate`)

```bash
# Buat database (jika belum ada)
mysql -h127.0.0.1 -P3306 -uroot -e "CREATE DATABASE IF NOT EXISTS folksart_iam CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"

# Jalankan migrasi skema fisik (000001 s.d. 000004)
go run . migrate up

# Isi data baseline idempoten (tenant folksart_consumer, 36 permissions, 10 roles, SoD rules)
go run . seed
```

Subcommand CLI lain yang tersedia:
- `go run . migrate down` — rollback migrasi (staging/dev saja)
- `go run . migrate force <version>` — pemulihan dirty state
- `go run . serve` — menjalankan HTTP API server (`PORT=8080`)
- `go run . scheduler` — menjalankan background cron scheduler
- `go run . worker` — menjalankan worker asinkron

### 2.2 Jalankan HTTP API Server

```bash
go run . serve
```

Verifikasi kesehatan server:
- Liveness: `GET http://localhost:8080/health/live` (`{"status":"ok", ...}`)
- Readiness: `GET http://localhost:8080/health/ready` (`status`: `"ready"` / `"degraded"` / `"shutting_down"` / `"not_ready"`)
- Prometheus Metrics: `GET http://localhost:8080/metrics`
- Swagger OpenAPI JSON: `GET http://localhost:8080/swagger/doc.json` (`host: localhost:8080`)

### 2.3 Local Dev Runtime Notes (Port `8080`)
- **Port Standar:** Runtime lokal & Insomnia distandardisasi di `PORT=8080` (`root_url=http://localhost:8080`, `base_url=http://localhost:8080/api/v1`).
- **Database DSN:** Default `DB_NAME` & `DB_REPLICA_NAME` adalah `folksart_iam` (`charset=utf8mb4&collation=utf8mb4_0900_ai_ci&parseTime=true&loc=UTC&multiStatements=false` saat runtime; `multiStatements=true` khusus CLI migrasi).
- **Readiness 4 Check Lokal:** Bila `DB_REPLICA_HOST` dikosongkan pada environment lokal, check `mysql_replica` otomatis dilewati sehingga `/health/ready` menampilkan 4 check (`mysql_primary`, `redis_session`, `redis_authz_cache`, `kms_keys`).
- **Single Redis Lokal:** Jika memakai 1 instance Redis (`127.0.0.1:6379`), pisahkan menjadi `REDIS_SESSION_DB=0` dan `REDIS_AUTHZ_DB=1`.

---

## 3. Cara Impor & Menggunakan Koleksi Insomnia

1. Buka aplikasi **Insomnia** → **Import** → **From File** → pilih [insomnia_collection.json](file:///Users/a2275/Project/artech/project/backend/folksart-be/backend-golang/docs/insomnia_collection.json).
2. Pilih environment **Base Environment**. Variabel utama sudah disiapkan:
   - `root_url`: `http://localhost:8080`
   - `base_url`: `http://localhost:8080/api/v1`
   - `device_id`: `dev-insomnia-01`
   - `tenant_id`: `0193a800-0000-7000-8000-000000000001` (`folksart_consumer`)
   - `tenant_slug`: `folksart_consumer`
   - `access_token`, `refresh_token`, `limited_action_token`, `session_id`, `service_client_id`, `service_client_secret`, `otp_code`, `totp_code`.

---

## 4. Alur Pengujian End-to-End (How-To)

### A. Registrasi Customer (Anti-Enumeration) & Login Opaque Token
1. Jalankan **`2. Customer CIAM Auth & Sessions` → `Register Customer (202 Anti-Enumeration)`**.
   - Header wajib: `X-Device-Id: {{ _.device_id }}`.
   - Respons selalu `202 Accepted`.
   - Saat `ENVIRONMENT=development` dan `OTP_STUB_DELIVERY=true`, kode OTP 6 digit muncul di log console `serve` pada field `otp_code` (mode produksi tidak pernah mencetak OTP).
2. Salin kode OTP ke variabel `otp_code`, lalu jalankan **`Verify Registration OTP`** (header `X-Device-Id` + `Idempotency-Key`).
   - Respons `200 OK` mengembalikan `data.accessToken` (`fat_v1_...`), `data.refreshToken` (`frt_v1_...`), dan `data.sessionId`.
3. Simpan `accessToken` → variabel `access_token` dan `refreshToken` → variabel `refresh_token`.
4. Cek profil via **`Get Current Profile (/auth/me)`** atau rotasi token via **`Refresh Token (RTR + Grace Window)`**.
5. **Simulasi Limit 4 Device (`409 MAX_DEVICES_REACHED`):**
   - Login 4 kali dengan `X-Device-Id` berbeda (`dev-1` s.d. `dev-4`).
   - Login ke-5 mengembalikan `409 Conflict` (`code: "MAX_DEVICES_REACHED"`) berisi `limited_action_token` (`fat_v1_lim_...`) berumur 3 menit.
   - Gunakan `limited_action_token` pada **`List Active Sessions`** & **`Revoke Device Session`**. Token terbatas ini ditolak `403 FORBIDDEN` pada `/auth/me`.

### B. CRUD Tenants (`4. Tenants (CRUD & Policy)`)
*Memerlukan akun dengan permission `tenant:killswitch:execute` (Create/List/Delete) atau `tenant:policy:manage` (Get/Patch/Policy/IDP).*
- **Create:** `POST /api/v1/tenants` → menghasilkan `id` tenant baru (`201 Created`).
- **Read (List & Detail):** `GET /api/v1/tenants` & `GET /api/v1/tenants/{tid}`.
- **Update:** `PATCH /api/v1/tenants/{tid}` (`name`, `dataRegion`), `PUT /api/v1/tenants/{tid}/security-policy`, `PUT /api/v1/tenants/{tid}/idp-configs`.
- **Delete (Soft-Delete + Kill-Switch):** `DELETE /api/v1/tenants/{tid}` (wajib Step-Up MFA < 5 menit; default tenant `folksart_consumer` dilindungi dari penghapusan).

### C. CRUD Service Clients & Phantom Token Introspection (`5. Internal Phantom Token & Service Clients`)
*Memerlukan akun dengan permission `iam:service_client:manage` / `iam:service_client:read`.*
- **Create:** `POST /api/v1/internal/service-clients` → mengembalikan `clientId` & `clientSecret` (ditampilkan satu kali). Simpan ke `service_client_id` & `service_client_secret`.
- **Read (List & Detail):** `GET /api/v1/internal/service-clients` & `GET /api/v1/internal/service-clients/{client_id}`.
- **Update:** `PATCH /api/v1/internal/service-clients/{client_id}` (ubah `name`, `allowedScopes`, `mtlsCertThumbprint`).
- **Introspect & JWKS (`ADR-005`):**
  - Panggil `POST /api/v1/internal/introspect` dengan header `X-Client-Id` & `X-Client-Secret` dan body `{"token": "{{ _.access_token }}"}` → mengembalikan klaim RFC 7662 + `phantom_jwt` (EdDSA TTL 60 detik).
  - Verifikasi public key melalui `GET /api/v1/internal/.well-known/jwks.json`.
- **Rotate Secret / Revoke / Delete:**
  - `POST /api/v1/internal/service-clients/{client_id}/rotate-secret`
  - `POST /api/v1/internal/service-clients/{client_id}/revoke`
  - `DELETE /api/v1/internal/service-clients/{client_id}`

### D. CRUD Roles, Directory Users & Policies (`6.`, `7.`, `8.`)
- **Roles:** `GET /roles`, `GET /roles/{id}`, `POST /roles`, `PATCH /roles/{id}`, `DELETE /roles/{id}` (system role dilindungi `403`), `POST /roles/assign/{id}`, `GET /permissions`
- **Users:** `GET /users`, `POST /users`, `PATCH /users/{id}`, `DELETE /users/{id}`
- **Policies:** `GET /policies`, `POST /policies`, `PATCH /policies/{id}`, `DELETE /policies/{id}`, `POST /policies/evaluate`
