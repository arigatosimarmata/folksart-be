# Deploy FolksArt BE di Ubuntu

GitHub Actions menjalankan tes Go untuk pull request ke `main` atau `dev` dan setiap push ke kedua branch. Push ke `main` atau tag rilis seperti `v1.2.0` membangun image Linux AMD64 dan ARM64 setelah tes lulus. Image `ghcr.io/arigatosimarmata/folksart-be` mendapat tag `sha-<commit>` dan, jika memakai tag rilis, tag versi. Salin referensi `image@sha256:...` dari ringkasan job **publish** untuk deploy.

Compose ini menyiapkan satu backend, MySQL 8.4, Redis sesi persisten, dan Redis cache otorisasi. Backend dipublikasikan ke loopback Ubuntu. MySQL dan Redis berada di jaringan internal Compose. Frontend mempunyai jalur deploy tersendiri.

## Persiapan pertama

Gunakan Docker Engine 28 atau lebih baru dan plugin Compose di Ubuntu. Docker Engine sebelum versi 28 dapat membiarkan perangkat di segmen LAN yang sama mengakses port yang dipublikasikan ke localhost. Dari checkout pada laptop, salin konfigurasi melalui Tailscale. Ganti `ubuntu@nama-server` dengan akun Linux dan hostname MagicDNS atau IP Tailscale server Anda. [Dokumentasi port Docker](https://docs.docker.com/engine/network/port-publishing/)

```bash
ssh ubuntu@nama-server 'mkdir -p ~/folksart-backend'
scp deploy/ubuntu/compose.yaml deploy/ubuntu/.env.example deploy/ubuntu/mysql-init.sh \
  ubuntu@nama-server:~/folksart-backend/
ssh ubuntu@nama-server
cd ~/folksart-backend
docker compose version
install -m 600 .env.example .env
```

Isi `.env` di server.

- Isi `FOLKSART_IMAGE` dengan referensi digest dari GitHub Actions. Set `FOLKSART_HTTP_PORT` jika port lokal 8080 sudah dipakai.
- Gunakan hasil `openssl rand -hex 32` yang berbeda untuk setiap password, secret, dan seed Ed25519 `PHANTOM_JWT_PRIVATE_KEY_HEX`. Pertahankan kunci aplikasi saat deploy ulang. Set `CORS_ALLOWED_ORIGINS` sesuai URL frontend yang diizinkan.
- Siapkan OTP produksi. Isi `OTP_RESEND_API_KEY` dan `OTP_RESEND_FROM`, atau isi `OTP_PRIMARY_URL` dengan gateway HTTPS dan kredensial yang diperlukan. Isi endpoint ArthaPay dan ClamAV jika integrasi tersebut dipakai.
- Simpan `.env` dan token registry di server. Untuk image GHCR privat, pakai token GitHub **classic** dengan izin `read:packages` dan akun yang punya akses ke package.

```bash
read -rsp 'GHCR token: ' GHCR_TOKEN
printf '\n'
printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u GITHUB_USERNAME --password-stdin
unset GHCR_TOKEN
docker compose --profile tools config --quiet
```

## Deploy dari sesi SSH Tailscale

Jalankan dari `~/folksart-backend`. Untuk volume MySQL baru, Compose membuat akun `iam_migrator` untuk perubahan skema dan akun `iam_app` dengan akses DML untuk runtime dan seed.

```bash
docker compose pull backend &&
docker compose up -d --wait mysql redis-session redis-authz &&
docker compose run --rm migrate &&
docker compose run --rm --no-deps backend seed &&
docker compose up -d --wait backend
```

Untuk rilis berikutnya, cadangkan database jika ada migrasi, ganti `FOLKSART_IMAGE` dengan digest baru, lalu ulangi rangkaian di atas. `migrate up` dan seed baseline bisa dijalankan ulang. Jika migrasi gagal, periksa pesan error sebelum meneruskan. Volume MySQL lama mempertahankan akun dan password yang sudah dibuat. Rotasi password perlu dilakukan di MySQL dan pada konfigurasi aplikasi.

```bash
docker compose ps
curl -fsS http://127.0.0.1:8080/health/ready
docker compose logs --tail=100 backend
```

Ganti port pada `curl` sesuai `FOLKSART_HTTP_PORT`. Readiness dapat mengembalikan `200` dengan status `degraded` ketika dependensi opsional bermasalah. Periksa isi JSON untuk melihat status tiap dependensi.

## Rollback aplikasi

Simpan digest versi yang sedang berjalan sebelum deploy. Jika skema database masih kompatibel dengan versi sebelumnya, set kembali `FOLKSART_IMAGE` ke digest lama, lalu jalankan:

```bash
docker compose pull backend && docker compose up -d --wait --no-deps backend
```

Uji readiness kembali. Untuk migrasi yang tidak kompatibel ke belakang, gunakan rencana pemulihan database dan backup yang sesuai sebelum menjalankan image lama.
