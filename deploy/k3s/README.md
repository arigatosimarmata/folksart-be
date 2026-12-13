# Deploy FolksArt BE di K3s (`/opt/app/folksart-be`)

Direktori operasional di server `artech` ditetapkan di `/opt/app/folksart-be`. Seluruh image rilis diambil dari GHCR menggunakan digest (`ghcr.io/arigatosimarmata/folksart-be@sha256:...`).

> **Catatan ArthaPay & ClamAV:** Pada rilis awal, `ARTHAPAY_BASE_URL` dan `CLAMAV_ADDR` dikosongkan (`""`) pada [`configmap.yaml`](./configmap.yaml). Ketika `ARTHAPAY_BASE_URL=""`, background worker outbox wallet dinonaktifkan, sedangkan endpoint Tutup Akun Mandiri (`/api/v1/account/closure-eligibility` & `POST /api/v1/account/close`) tetap dapat dijalankan bagi user tanpa `wallet_ref` (tetap fail-closed `503` jika user sudah memiliki `wallet_ref`). Untuk mengaktifkan upload biner KYC (`/users/:id/kyc/upload-url`), deploy [`clamav.yaml`](./clamav.yaml) lalu isi `CLAMAV_ADDR`.

---

## 1. Persiapan Namespace & Secret (Sekali / Saat Rotasi)

Terapkan namespace terlebih dahulu:

```bash
kubectl apply -f namespace.yaml
```

### 1.1 Pull Secret GHCR (`ghcr-pull-secret`)

Gunakan GitHub **classic** PAT dengan scope `read:packages`:

```bash
kubectl -n folksart-be create secret docker-registry ghcr-pull-secret \
  --docker-server=ghcr.io \
  --docker-username=GITHUB_USERNAME \
  --docker-password=GHCR_READ_PACKAGES_TOKEN \
  --dry-run=client -o yaml | kubectl apply -f -
```

### 1.2 Runtime Secret (`folksart-be-runtime`, DML-only)

Secret ini **hanya** berisi kredensial runtime (`DB_USER=iam_app` dengan hak `SELECT, INSERT, UPDATE, DELETE` saja), Redis password, secret kriptografi, dan kredensial OTP. **Jangan** masukkan kredensial migrator (`iam_migrator`) ke sini.

Siapkan `/opt/app/folksart-be/.env` berizin `0600` dari template root `.env.example` (hapus/jangan duplikasi kunci non-secret yang sudah ada di `configmap.yaml`, atau biarkan Secret hanya memuat variabel sensitif berikut):

```env
DB_USER=iam_app
DB_PASSWORD=<password-dml>
REDIS_SESSION_PASSWORD=<password-redis-session>
REDIS_AUTHZ_PASSWORD=<password-redis-authz>
JWT_SECRET=<openssl rand -hex 32>
TOKEN_PEPPER_V1=<openssl rand -hex 32>
BLIND_INDEX_KEY=<openssl rand -hex 32>
KMS_MASTER_KEY=<openssl rand -hex 32>
PHANTOM_JWT_PRIVATE_KEY_HEX=<openssl rand -hex 32>
INTERNAL_HEALTH_SECRET=<openssl rand -hex 32>
ARTHAPAY_WEBHOOK_SECRET=<openssl rand -hex 32>
OTP_RESEND_API_KEY=<resend-api-key>
OTP_RESEND_FROM=FolksArt Auth <noreply@domainkamu.com>
OTP_PRIMARY_URL=
OTP_API_KEY=
OTP_BACKUP_URL=
OTP_BACKUP_API_KEY=
```

Lalu buat/perbarui Secret-nya:

```bash
kubectl -n folksart-be create secret generic folksart-be-runtime \
  --from-env-file=/opt/app/folksart-be/.env \
  --dry-run=client -o yaml | kubectl apply -f -
```

### 1.3 Migration Secret (`folksart-be-migration`, DDL)

Secret ini **hanya** dipakai oleh `job-migrate.yaml` (`iam_migrator` dengan hak DDL). Siapkan `/opt/app/folksart-be/.env.migration` berizin `0600`:

```env
DB_HOST=<host-mysql-terjangkau-dari-pod>
DB_PORT=3306
DB_NAME=folksart_iam
DB_USER=iam_migrator
DB_PASSWORD=<password-ddl>
DB_SSL_MODE=preferred
```

Lalu buat/perbarui Secret-nya:

```bash
kubectl -n folksart-be create secret generic folksart-be-migration \
  --from-env-file=/opt/app/folksart-be/.env.migration \
  --dry-run=client -o yaml | kubectl apply -f -
```

---

## 2. Konfigurasi Non-Secret (`configmap.yaml`)

Sebelum rilis, perbarui nilai placeholder pada [`configmap.yaml`](./configmap.yaml):
- `DB_HOST`: alamat privat MySQL 9.7 yang dapat dijangkau dari dalam Pod K3s (bukan `127.0.0.1`).
- `DB_SSL_MODE`: sesuaikan dengan konfigurasi TLS MySQL (`preferred`, `true`, atau `disable`).
- `REDIS_SESSION_ADDR` dan `REDIS_AUTHZ_ADDR`: alamat privat kedua Redis yang dapat dijangkau dari dalam Pod K3s.
- `CORS_ALLOWED_ORIGINS`: URL frontend HTTPS produksi (tanpa `*`).

---

## 3. Urutan Eksekusi Rilis (Wajib Berurutan)

Ganti `REPLACE_WITH_RELEASE_DIGEST` pada `job-migrate.yaml`, `job-seed.yaml`, dan `deployment.yaml` dengan digest rilis yang **sama** dari workflow `publish` (`backend-ghcr.yml`).

1. **Cadangkan database `folksart_iam`** sebelum menjalankan migrasi skema.
2. **Terapkan resource dasar**:
   ```bash
   kubectl apply -f namespace.yaml -f configmap.yaml -f pvc.yaml -f service.yaml
   ```
3. **Jalankan Job migrasi skema dan tunggu selesai sukses**:
   ```bash
   kubectl -n folksart-be delete job folksart-be-migrate --ignore-not-found
   kubectl apply -f job-migrate.yaml
   kubectl -n folksart-be wait --for=condition=complete --timeout=180s job/folksart-be-migrate
   kubectl -n folksart-be logs job/folksart-be-migrate
   ```
   > Jika Job migrasi gagal, **hentikan rollout**. Periksa log Job dan status tabel `schema_migrations` sebelum mengulang atau melakukan pemulihan dari backup.
4. **Jalankan Job seed baseline (idempotent, memakai akun DML `iam_app`)**:
   ```bash
   kubectl -n folksart-be delete job folksart-be-seed --ignore-not-found
   kubectl apply -f job-seed.yaml
   kubectl -n folksart-be wait --for=condition=complete --timeout=120s job/folksart-be-seed
   kubectl -n folksart-be logs job/folksart-be-seed
   ```
5. **Deploy backend API & tunggu readiness**:
   ```bash
   kubectl apply -f deployment.yaml
   kubectl -n folksart-be rollout status deployment/folksart-be-backend --timeout=180s
   ```
6. **Opsional/KYC Upload — Aktifkan ClamAV (`clamd`) di K3s** *(diperlukan untuk `POST /users/:id/kyc/upload-url`)*:
   - Pastikan sisa RAM node cluster mencukupi (**1.25–2 GiB** untuk profil demo/staging; manifest memakai signature DB bawaan `clamav/clamav:1.4` dengan `CLAMAV_NO_FRESHCLAMD=true` sehingga tidak ada lonjakan reload ganda. Untuk produksi, aktifkan kembali `freshclam` + PVC `/var/lib/clamav` dan set `ConcurrentDatabaseReload no` atau limit `4Gi`).
   - Terapkan manifest [`clamav.yaml`](./clamav.yaml) yang berisi Deployment `folksart-clamav`, Service `folksart-clamav:3310`, dan `NetworkPolicy` khusus dari pod backend:
     ```bash
     kubectl apply -f clamav.yaml
     kubectl -n folksart-be rollout status deployment/folksart-clamav --timeout=300s
     ```
   - Perbarui [`configmap.yaml`](./configmap.yaml) dengan `CLAMAV_ADDR: "folksart-clamav.folksart-be.svc.cluster.local:3310"`, lalu `kubectl apply -f configmap.yaml` dan `kubectl -n folksart-be rollout restart deployment/folksart-be-backend`.
   - Jika memakai migrasi `000009` (biodata KTP/NIK terenkripsi + 8 jenis `docType`), pastikan `job-migrate.yaml` sudah dijalankan sebelum traffic masuk.
7. **Publikasikan HTTPS Ingress** *(setelah `IngressClass` dan penerbit TLS/Let's Encrypt aktif di cluster K3s)*:
   Perbarui `ingressClassName`, host `api.REPLACE_WITH_DOMAIN`, dan issuer di [`ingress.yaml`](./ingress.yaml), lalu:
   ```bash
   kubectl apply -f ingress.yaml
   ```

---

## 4. Verifikasi & Rollback

### Verifikasi Internal Cluster

```bash
kubectl -n folksart-be get pods,svc,ingress
kubectl -n folksart-be logs deploy/folksart-be-backend --tail=100
kubectl -n folksart-be port-forward svc/folksart-be-backend 18080:80 &
curl -fsS http://127.0.0.1:18080/health/ready
```

### Rollback

- **Jika migrasi skema masih kompatibel ke belakang:**
  ```bash
  kubectl -n folksart-be rollout undo deployment/folksart-be-backend
  kubectl -n folksart-be rollout status deployment/folksart-be-backend --timeout=180s
  ```
- **Jika migrasi skema tidak kompatibel ke belakang:** pulihkan database dari backup pra-rilis terlebih dahulu (atau jalankan langkah rollback terverifikasi), baru kembalikan digest Deployment ke versi sebelumnya.
