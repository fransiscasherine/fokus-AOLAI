# Fokus API (Node.js)

Backend REST untuk rancangan aplikasi Fokus. Menggunakan Express, SQLite, JWT, dan bcrypt. Data SQLite disimpan di `data/fokus.sqlite` secara default.

## Menjalankan

```bash
npm install
Copy-Item .env.example .env
# Isi JWT_SECRET dengan string acak panjang di .env
npm run dev
```

Server berjalan di `http://localhost:3000`. CORS dapat dibatasi lewat `CORS_ORIGIN` (daftar origin dipisah koma). Semua endpoint memakai prefix `/api`; JSON error memiliki bentuk `{ "error": "..." }`.

## Autentikasi

| Method | Endpoint | Fungsi |
|---|---|---|
| POST | `/api/auth/register` | Buat akun `{name,email,password}`; password minimal 8 karakter |
| POST | `/api/auth/login` | Login `{email,password}`; mengembalikan `token` dan `user` |
| POST | `/api/auth/logout` | Logout, mencabut token saat ini |
| GET | `/api/auth/me` | Profil akun saat ini |

Untuk endpoint terlindungi kirim header `Authorization: Bearer <token>`. Token berlaku 7 hari.

## Endpoint fitur

| Method | Endpoint | Fungsi |
|---|---|---|
| GET/PATCH | `/api/profile` | Baca profil atau ubah `{name,email,password,settings}`. Settings: `cameraCheckEnabled`, `distractionAlertsEnabled`, `breakInterval` (25/45/60/90), `faceCalibration` |
| POST | `/api/sessions` | Mulai sesi `{subject,mode:"stopwatch"}` atau timer `{subject,mode:"timer",durationTarget:25}` (menit) |
| GET | `/api/sessions/active` | Sesi yang sedang berjalan/dijeda, termasuk `currentElapsedSeconds` |
| GET | `/api/sessions?limit=30&offset=0` | Riwayat sesi |
| GET | `/api/sessions/:id` | Detail sesi dan linimasa event |
| POST | `/api/sessions/:id/pause` | Jeda sesi |
| POST | `/api/sessions/:id/resume` | Lanjutkan sesi |
| POST | `/api/sessions/:id/end` | Akhiri dan simpan durasi fokus |
| POST | `/api/sessions/:id/cancel` | Batalkan sesi |
| POST | `/api/sessions/:id/events` | Log `{type,note?}`. Type: `distraction`, `note`, `break_started`, `break_ended` |
| GET/POST | `/api/journals` | Daftar jurnal (opsional `from`/`to` YYYY-MM-DD) atau buat `{title,whatLearned,mood,difficulty,tags,reflection,sessionId?}` |
| GET/PATCH/DELETE | `/api/journals/:id` | Baca, ubah, atau hapus jurnal |
| GET | `/api/dashboard?date=YYYY-MM-DD` | Ringkasan fokus, sesi, jurnal, gangguan serta data sesi harian |
| GET | `/api/calendar?year=2026&month=12` | Agregat durasi/sesi per hari untuk kalender jurnal |
| GET | `/api/health` | Pemeriksaan server |

Satu akun hanya dapat memiliki satu sesi aktif atau dijeda pada satu waktu. Jurnal dan sesi diisolasi per akun. Database dan tabel dibuat otomatis saat server mulai.

## Contoh alur stopwatch

1. `POST /api/sessions` dengan `{ "subject": "Artificial Intelligence", "mode": "stopwatch" }`.
2. Selama belajar, kirim event catatan/gangguan ke `/api/sessions/:id/events`.
3. Opsional jeda dan lanjutkan melalui endpoint `pause` dan `resume`.
4. Akhiri lewat `POST /api/sessions/:id/end`, lalu simpan refleksi lewat `POST /api/journals` dengan `sessionId`.
