# FolksArt IAM Identity Governance Suite - Go & MySQL Back-End

This repository contains the Go backend for the **FolksArt IAM Identity Governance Suite**.

It implements secure storage for corporate identity directories (Subject Principals) and operational audit trails on top of a relational **MySQL RDBMS**.

---

## 🛠️ Technology Stack & Architecture

- **Runtime**: Go `1.26+` lokal (`golang:1.26-alpine` pada [Dockerfile](Dockerfile)), Fiber v2, Cobra CLI (`serve`, `migrate`, `seed`, `scheduler`, `worker`)
- **Architecture**: Go Clean Architecture 4 Layer (`internal/domain`, `internal/repositories` & `internal/clients`, `internal/usecases`, `internal/handlers` / `routes`)
- **RDBMS**: MySQL `8.0+` Primary (tanpa read replica pada baseline rilis awal single-host; `DB_REPLICA_HOST=` dikosongkan)
- **Redis (`ADR-004`)**: 2 alamat/instance Redis terpisah — Session & Control Store (`noeviction`) dan AuthZ Cache (`allkeys-lru`)
- **Migrations**: `golang-migrate/migrate/v4` (`./migrations/*.sql`) dijalankan terpisah dari proses `serve`
- **Container**: Multi-stage Docker build (`golang:1.26-alpine` → `alpine:3.23`), berjalan sebagai user non-root `iam`, menyertakan `./migrations`, `ENTRYPOINT ["./iam-governance-service"]`, `CMD ["serve"]`

---

## 📂 Design Structure

```
/backend-golang
│
├── config/
│   └── db.go             # Verifies connection & structures DB pooling
├── models/
│   └── models.go         # Strongly typed model representations of User and Audit
├── handlers/
│   ├── user.go           # Subject Principal enrollments, attributes, delete & CSV
│   └── audit.go          # Querying audit trails and manual system entries
├── routes/
│   └── routes.go         # Endpoint map and HTTP option cors controller queries
├── docs/
│   ├── swagger.json      # OpenAPI 3.0 specification
│   └── index.html        # Swagger UI consumer
├── schema.sql            # Script to run tables and enterprise seeds 
├── go.mod                # Go module descriptors file
├── Dockerfile            # Compile & compact multistage run commands
└── README.md             # Standard technical documentation
```

---

## 💾 Relational Data Schema Map

The table structures are designed as follows:

### 1. `iam_users` (Subject Principals Table)
* `id` (VARCHAR 50, PRIMARY KEY) - Secure client Reference ID
* `name` (VARCHAR 100) - Real corporate name
* `username` (VARCHAR 50, UNIQUE) - LDAP/ActiveDirectory matching username
* `email` (VARCHAR 100) - Corporate electronic address
* `phone` (VARCHAR 30) - Enterprise phone index
* `role` (VARCHAR 50) - Evaluates access: `Administrator` | `Security Officer` | `End User`
* `status` (VARCHAR 50) - Status index: `Active` | `Banned` | `Deactivated`
* `kyc_status` (VARCHAR 50) - Compliance: `Pending` | `Verified` | `Failed` | `Suspicious`
* `department` (VARCHAR 100) - E.g. Security Operations, Legal, Engineering
* `risk_score` (INT) - Score calculated by threat analyzer vectors (0 - 100)
* `mfa_enabled` (BOOLEAN) - Guard shield indicator
* `created_at` (TIMESTAMP) - Verification timestamp

### 2. `audit_logs` (Administrative Logs Table)
* `id` (VARCHAR 50, PRIMARY KEY) - Unique security event UUID
* `timestamp` (TIMESTAMP) - Time of operator action
* `actor` (VARCHAR 50) - Username representing operator
* `action` (TEXT) - Description of state modification
* `target` (VARCHAR 100) - Affected Identity/System principal
* `severity` (VARCHAR 30) - Severity index: `Critical` | `High` | `Medium` | `Low`

---

## ⚙️ Configuration, DSN Mapping, & Connection Topology (Single-Host)

Gunakan placeholder konfigurasi di [.env.example](.env.example). Format `BuildMySQLDSN` tidak berubah (`<user>:<password>@tcp(<host>:<port>)/<name>?charset=utf8mb4&collation=utf8mb4_0900_ai_ci&loc=UTC&parseTime=true&readTimeout=5s&timeout=3s&writeTimeout=5s&multiStatements=<bool>`).

| Variable / Area | Host-Native Example | Container Example | Operational Notes |
|---|---|---|---|
| `ENVIRONMENT` | `development` / `production` | `production` | Mode produksi memerlukan secret runtime dan penyedia OTP. Route KYC dan JIT dasar memakai otorisasi tenant. |
| `DB_HOST` · `DB_PORT` · `DB_NAME` · `DB_SSL_MODE` | `localhost` · `3306` · `folksart_iam` · `disable` | `host.docker.internal` atau `mysql` · `3306` | Di dalam container, `localhost` menunjuk ke container itu sendiri; arahkan ke service host/network yang dapat dijangkau. |
| `DB_USER` · `DB_PASSWORD` (Runtime `serve`/`seed`) | `<iam_app_user>` · `<placeholder>` | `<iam_app_user>` · `<placeholder>` | Menggunakan `multiStatements=false` (izin DML minimum). |
| `DB_USER` · `DB_PASSWORD` (Pre-deploy `migrate up`) | `<iam_migrator_user>` · `<placeholder>` | `<iam_migrator_user>` · `<placeholder>` | Menggunakan `multiStatements=true` (izin DDL khusus job migrasi). |
| `DB_REPLICA_HOST` | `""` (kosong) | `""` (kosong) | Rilis awal single-host tidak memakai read replica; fallback dikontrol ke Primary. |
| `REDIS_SESSION_ADDR` / `_DB` | `127.0.0.1:6379` / `0` | `redis-session:6379` atau `host.docker.internal:6379` | Redis `noeviction` untuk sesi, epoch AuthZ, device slot, & rate limit. |
| `REDIS_AUTHZ_ADDR` / `_DB` | `127.0.0.1:6380` / `0` | `redis-authz:6380` atau `host.docker.internal:6380` | Redis `allkeys-lru` untuk bundle AuthZ immutable (2 instance di host sama diperbolehkan). |
| `OTP_STUB_DELIVERY` · `OTP_RESEND_API_KEY` · `OTP_RESEND_FROM` | `true` + keduanya kosong untuk stub | `false` + API key dari secret store + `FolksArt <auth@mail.example.test>` | Resend mengirim langsung dari proses API. Sender produksi harus memakai domain yang diverifikasi di Resend. |
| `OTP_PRIMARY_URL` · `OTP_BACKUP_URL` | Endpoint fixture HTTP(S) opsional | HTTPS | `OTP_PRIMARY_URL` adalah alternatif untuk Resend. `OTP_BACKUP_URL` dapat menerima email failover dan OTP perubahan nomor (`channel=phone`). Gunakan `OTP_BACKUP_API_KEY` bila kredensial backup berbeda. |
| `OTP_TIMEOUT` | `1s` per percobaan | `1s` per percobaan | Register dan forgot memiliki anggaran kerja total `3.5s`, termasuk database, hashing dan panggilan provider. |

Registrasi membuktikan kepemilikan email sebelum akun dibuat. Nomor telepon ditambahkan lewat perubahan kontak dan OTP ke nomor E.164, dengan gateway SMS yang dikonfigurasi. OTP register, forgot/reset, dan perubahan email dapat dikirim langsung lewat Resend. Simpan API key di konfigurasi runtime server.

Peringatan perubahan kontak dikirim ke kontak lama oleh proses API melalui outbox. Destinasi disimpan terenkripsi. Saat menambah nomor pertama, peringatan dikirim ke email terverifikasi. Gateway HTTPS generik harus menangani pesan OTP (`channel`, `destination`, `purpose`, `code`) dan peringatan (`purpose=contact_change_alert`, `message`, header `Idempotency-Key`).

Smoke test inbox memakai akun staging dan mailbox uji. Jalankan `/api/v1/auth/register` lalu `/api/v1/auth/register/verify`, ulangi dengan `/api/v1/auth/password/forgot` dan `/api/v1/auth/password/reset`, lalu verifikasi perubahan email ke mailbox uji kedua. Ambil kode dari email yang diterima. Respons `202` hanya mengonfirmasi API menerima permintaan. Contoh payload dan header tersedia di [API Contract](https://app.notion.com/p/42cfdb3fed1181b787e3d31c1d8ca765).

---

## 🚀 Speed-Start Instructions (Single-Host)

### 1. Run Host-Native (Langkah Terpisah)
```bash
cd backend-golang
cp .env.example .env  # isi placeholder DB, Redis, secret produksi, & OTP provider

# 1) Pre-deploy: migrasi skema (memakai DB_* dengan multiStatements=true)
go run . migrate up

# 2) Idempotent seed baseline (tenant, permissions, system roles, SoD rules)
go run . seed

# 3) Jalankan HTTP API server (memakai DB_* dengan multiStatements=false)
go run . serve
```

Verifikasi kesehatan:
- `GET http://localhost:8080/api/v1/health/live` → `200` (`status: "ok"`)
- `GET http://localhost:8080/api/v1/health/ready` → `200` (`status: "ready"`, 4 check tanpa `mysql_replica` bila `DB_REPLICA_HOST` kosong)

*(Smoke test native dari paket bersih dengan MySQL dan 2 instance Redis sementara sudah lulus `migrate up`, `seed`, serta `/api/v1/health/live` dan `/api/v1/health/ready` HTTP `200`.)*

### 2. Run using Docker Container (`Dockerfile`)
Untuk rilis berbasis GHCR dan deploy manual melalui SSH Tailscale, lihat [panduan Ubuntu](../deploy/ubuntu/README.md).

`backend-golang/Dockerfile` menggunakan Go `1.26`, image runtime non-root `iam`, menyertakan `./migrations`, serta `ENTRYPOINT ["./iam-governance-service"]` dan `CMD ["serve"]`. `migrate up` dan `seed` tetap dijalankan sebagai langkah terpisah sebelum `serve`:

```bash
cd backend-golang
docker build -t folksart-iam-backend:local .

# Simpan masing-masing env file di luar direktori repo dengan izin baca terbatas.
# Gunakan nama service yang dapat dijangkau di jaringan internal host.
docker run --rm --network iam-local --env-file /etc/folksart/iam-migrate.env folksart-iam-backend:local migrate up

# Langkah 2: Seed baseline (idempoten, opsional ulang)
docker run --rm --network iam-local --env-file /etc/folksart/iam-runtime.env folksart-iam-backend:local seed

# Langkah 3: Jalankan runtime API (default CMD serve, gunakan kredensial iam_app)
docker run -d --network iam-local -p 127.0.0.1:8080:8080 --name iam-backend --env-file /etc/folksart/iam-runtime.env folksart-iam-backend:local
```

> **Eksposur dan verifikasi rilis**
> - KYC metadata/review dasar dan JIT dasar tersedia di rute produksi dengan pemeriksaan tenant dan izin. Direktori `/users`, audit legacy, notifikasi legacy, dan laporan tetap khusus development.
> - Build image Linux `arm64`, `migrate up`, `seed`, dan dua health probe lulus dengan MySQL 8.4 dan dua Redis lokal. Registrasi, reset, perubahan kontak dan peringatan lulus melalui penerima HTTPS lokal.
> - Restore MySQL logis lulus dengan fixture. Restore RDB Redis Session juga lulus, termasuk akses sesi fixture setelah restart API dengan cache AuthZ kosong.
> - Smoke test inbox vendor dan restore lingkungan target masih terbuka. Pengujian gateway mTLS/Phantom Token dilakukan saat gateway dipasang. Konsistensi lintas replika dan SLO Multi-AZ masuk tahap *scale-out*.

---

## 📡 API Documentation & Testing

The project includes built-in Swagger UI documentation for all governance endpoints.

- **Swagger UI**: `http://localhost:8080/swagger/index.html`
- **OpenAPI JSON**: `http://localhost:8080/swagger/doc.json`
- **Health Probes**: `http://localhost:8080/api/v1/health/live` & `http://localhost:8080/api/v1/health/ready`
- **Panduan Lengkap & Koleksi Insomnia**: lihat [HOW_TO_API.md](docs/HOW_TO_API.md) dan [insomnia_collection.json](docs/insomnia_collection.json). *(Catatan: contoh `/api/v1/users` dan `/api/v1/audit-logs` di bawah hanya aktif saat `ENVIRONMENT=development` dengan `Authorization: Bearer <opaque_token>`.)*

### Manual Curl Examples

#### 1. List Users with Search and Filters
```bash
curl -X GET "http://localhost:8080/api/v1/users?search=Connor&role=Administrator"
```

### 2. Enroll a New Identity (Subject Principal)
```bash
curl -X POST http://localhost:8080/api/v1/users \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Kyle Reese",
    "email": "kreese@cyberdyne.org",
    "role": "Security Officer",
    "department": "Security Operations",
    "operator": "sarah_connor"
  }'
```

### 3. Patch Identity Attributes & KYC Risk score
```bash
curl -X PATCH http://localhost:8080/api/v1/users/usr-8821 \
  -H "Content-Type: application/json" \
  -d '{
    "status": "Active",
    "riskScore": 15,
    "kycStatus": "Verified",
    "mfaEnabled": true,
    "operator": "marcus_wright"
  }'
```

### 4. Download Complete Directory as Secure CSV
```bash
curl -o identity_export.csv "http://localhost:8080/api/v1/export/csv"
```

### 5. Fetch Audit Trail Console logs
```bash
curl -X GET "http://localhost:8080/api/v1/audit-logs?severity=Critical"
```
