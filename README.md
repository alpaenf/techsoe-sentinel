# TECHSOE SENTINEL

### Security Scanner & AI Remediation Toolkit

[![CI](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.2.0-informational.svg)](CHANGELOG.md)

> *"Detect Vulnerabilities. Fix Securely. Verify Everything."*

**A Security Product by [TechSoe](https://techsoe.com)** • **Developed by [Alfaen](https://alfaen.techsoe.com)**

---

## Apa Itu TechSoe Sentinel? (Versi Singkat & Mudah)

Bayangkan **TechSoe Sentinel** seperti **satpam otomatis untuk kode program kamu**.

Sebelum aplikasi kamu di-upload ke server atau GitHub, cukup jalankan perintah di terminal. TechSoe Sentinel akan membantu kamu:

1. **Cari celah keamanan** di kode kamu (misalnya SQL Injection, XSS, password/API key yang tidak sengaja ketulis di kode, atau library yang rentan).
2. **Jelaskan masalahnya dengan bahasa yang jelas** — kenapa berbahaya dan apa standar keamanannya (OWASP / CWE).
3. **Buatkan instruksi perbaikan untuk AI Coding Agent** (Cursor, OpenAI Codex, Claude Code, Google Antigravity, atau Universal) **100% lokal di komputermu** tanpa mengirim kode ke internet.
4. **Cek ulang (verifikasi)** setelah diperbaiki untuk memastikan celahnya benar-benar hilang dan tidak bikin celah baru.

**Bahasa yang didukung saat ini:** PHP, JavaScript, TypeScript, dan Python (`32` aturan keamanan standar `TSS-*`).

---

## Cara Install Super Simpel (Cukup 1 Baris!)

Pilih cara yang paling sesuai dengan kebutuhan kamu:

### Opsi 1: Langsung Aktifkan sebagai AI Agent Skill (1 Baris — Tanpa Install Binary!)

Cocok kalau kamu pakai **Google Antigravity, Cursor, Claude Code, atau OpenAI Codex** dan ingin AI langsung pintar mengaudit, memperbaiki, dan memverifikasi keamanan kode berdasarkan 32 rules `TSS-*` TechSoe Sentinel:

```bash
npx skills add alpaenf/techsoe-sentinel
```

Selesai! Tidak perlu install Rust, tidak perlu ekstrak file `.zip` — skill `techsoe-sentinel`, `techsoe-sentinel-remediate`, dan `techsoe-sentinel-review` langsung aktif di AI agent kamu.

---

### Opsi 2: Install CLI + Dashboard `localhost:3000` (1 Baris — Otomatis Masuk `PATH`!)

Cocok kalau kamu ingin menjalankan `techsoe-sentinel init`, `techsoe-sentinel scan .`, dan membuka **Dashboard Lokal `http://localhost:3000`** dari folder proyek mana saja tanpa error *"not recognized"*:

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.ps1 | iex
```

**macOS / Linux (Terminal):**
```bash
curl -fsSL https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.sh | sh
```

Script di atas otomatis mengunduh binary terbaru dari GitHub Releases, menyalin `rules/` + `integrations/` + `agents/`, dan langsung mendaftarkan `techsoe-sentinel` ke `PATH` kamu!

Langsung tes di terminal yang sama:
```bash
techsoe-sentinel --version
```

---

### Opsi 3: Download Manual / Build dari Source Code

<details>
<summary>Klik di sini jika ingin download manual dari GitHub Releases atau compile sendiri dengan Rust</summary>

#### Download Manual (GitHub Releases)
1. Buka **[GitHub Releases](https://github.com/alpaenf/techsoe-sentinel/releases/latest)** dan download file sesuai OS kamu (`.zip` untuk Windows, `.tar.gz` untuk macOS/Linux).
2. Ekstrak arsipnya, lalu jalankan `./techsoe-sentinel --version` (atau `.\techsoe-sentinel.exe --version` di Windows).

#### Build dari Source Code (Rust)
```bash
git clone https://github.com/alpaenf/techsoe-sentinel.git
cd techsoe-sentinel
cargo build --release
```

</details>

---

## Cara Membuka Dashboard Lokal (`http://localhost:3000`)

Masuk dulu ke folder proyek kamu di terminal (contoh: `cd C:\laragon\www\proyek-saya`), lalu jalankan salah satu perintah ini:

**1. Langsung Scan + Buka Dashboard di Browser (Paling Praktis):**
```bash
techsoe-sentinel scan . --dashboard --open
```

**2. Buka Dashboard Saja (dari hasil scan terakhir):**
```bash
techsoe-sentinel dashboard --open
```
*(Kalau browser tidak terbuka otomatis, cukup ketik manual **`http://localhost:3000`** di Chrome / Edge / Firefox.)*

**3. Kalau port `3000` sudah dipakai aplikasi lain (misal React/Next.js), ganti port-nya:**
```bash
techsoe-sentinel dashboard --port 4000 --open
```

> **Penting untuk Pemula:**
> - **Jangan tutup terminal** selama kamu membuka `http://localhost:3000` (server dashboard berjalan lokal di terminal tersebut). Tekan **`Ctrl + C`** di terminal kalau sudah selesai.
> - **Auto-Sinkron Real-Time:** Biarkan dashboard terbuka di browser, lalu di terminal kedua jalankan `techsoe-sentinel scan .` atau `techsoe-sentinel verify` — tampilan dashboard di `localhost:3000` akan **otomatis update sendiri**!
> - Di dalam dashboard tersedia **keterangan error scanner**, detail kerentanan (`file:line` + bukti kode), dan tombol **1-Klik Salin Prompt** siap tempel untuk Cursor, OpenAI Codex, Claude Code, Google Antigravity, dan Universal Agent.

---

## Install Mesin Scanner Pendukung (Penting!)

TechSoe Sentinel bekerja bersama mesin scanner open-source populer agar hasil deteksinya akurat:

| Mesin Scanner | Fungsinya | Wajib / Opsional |
|---|---|---|
| **Semgrep** | Membaca kode untuk mencari bug keamanan (SQLi, XSS, dll.) | Direkomendasikan |
| **Gitleaks** | Mencari password / API key / private key yang bocor di kode | Direkomendasikan |
| **Trivy** | Mengecek library/dependency yang punya CVE | Opsional (aktif di config) |

### Cara Pasang Cepat

**Windows (PowerShell):**
```powershell
# 1. Pasang Gitleaks (via Winget)
winget install Gitleaks.Gitleaks

# 2. Pasang Semgrep (butuh Python / pip)
pip install semgrep

# 3. (Opsional) Pasang Trivy untuk scan dependency
winget install AquaSecurity.Trivy
```

**macOS (Homebrew):**
```bash
brew install semgrep gitleaks
# Opsional:
brew install trivy
```

**Linux (Ubuntu / Debian):**
```bash
# Semgrep (via pipx / pip)
pip install semgrep

# Gitleaks & Trivy: lihat panduan resmi
# https://github.com/gitleaks/gitleaks
# https://trivy.dev/
```

> **Tenang saja!** Kalau Semgrep atau Gitleaks belum sempat dipasang, TechSoe Sentinel **tidak akan bohong bilang kode kamu aman (`PASS`)**. Dia akan jujur menampilkan status `UNAVAILABLE` beserta petunjuk instalasinya.

---

## Tutorial 5 Menit: Cara Pakai di Proyek Kamu

Buka terminal, lalu masuk ke folder proyek yang ingin kamu periksa (misalnya `cd C:\laragon\www\proyek-saya` atau `cd ~/projects/proyek-saya`).

### Langkah 1 — Buat File Konfigurasi (`init`)

```bash
techsoe-sentinel init
```

Perintah ini akan otomatis mendeteksi bahasa pemrograman di proyek kamu dan membuat file `techsoe-sentinel.yaml`.

### Langkah 2 — Scan Kode Proyek (`scan`)

```bash
techsoe-sentinel scan .
```

Ingin scan satu bahasa saja (misalnya PHP)?
```bash
techsoe-sentinel scan . --language php
```

Ingin hasilnya langsung dalam format JSON atau SARIF?
```bash
techsoe-sentinel scan . --format json
techsoe-sentinel scan . --format sarif --output hasil.sarif
```

**Cara baca Exit Code (berguna untuk CI/CD):**
- `0` → Aman (tidak ada temuan yang melewati batas severity).
- `1` → Ada celah keamanan yang perlu diperbaiki.
- `2` → Scan belum lengkap (misalnya Semgrep/Gitleaks belum terpasang atau error).

### Langkah 3 — Pahami Masalahnya (`explain`)

Misalnya hasil scan memunculkan kode aturan **`TSS-DB-001`**, ketik:

```bash
techsoe-sentinel explain TSS-DB-001
```

TechSoe Sentinel akan menampilkan penjelasan lengkap: apa bahayanya, standar OWASP/CWE terkait, cara memperbaikinya, dan checklist verifikasinya.

### Langkah 4 — Buat Instruksi Perbaikan untuk AI Agent (`remediate`)

Pilih AI coding assistant yang kamu pakai (`cursor`, `codex`, `claude-code`, `antigravity`, atau `universal`):

```bash
# Contoh untuk Cursor (simpan ke file remediation.md)
techsoe-sentinel remediate --agent cursor --mode assisted --output remediation.md

# Contoh untuk Google Antigravity
techsoe-sentinel remediate --agent antigravity

# Contoh untuk OpenAI Codex atau Claude Code
techsoe-sentinel remediate --agent codex
techsoe-sentinel remediate --agent claude-code
```

Tinggal berikan isi file `remediation.md` tersebut ke AI coding agent kamu agar perbaikannya rapi, aman, dan tidak merusak fitur lain.

### Langkah 5 — Verifikasi Hasil Perbaikan (`verify`)

Setelah kode diperbaiki (oleh kamu atau AI), **jangan langsung percaya begitu saja** — wajib scan ulang:

```bash
techsoe-sentinel verify
```

Mau sekalian jalankan automated test proyek kamu saat verifikasi?
```bash
techsoe-sentinel verify --test-cmd "npm test"
```

Lihat riwayat perbaikan dari waktu ke waktu:
```bash
techsoe-sentinel verify --history
```

Status verifikasi yang mungkin muncul:
- `VERIFIED` → Semua temuan awal sudah beres, tidak ada celah baru, dan test lulus.
- `PARTIALLY_VERIFIED` → Sebagian temuan beres, sebagian masih tersisa.
- `NOT_RESOLVED` → Temuan awal masih ada semua.
- `VERIFICATION_FAILED` → Scanner gagal/belum terpasang, test gagal, atau malah muncul celah baru.

### Langkah 6 — Buka Dashboard Lokal di Browser (`localhost:3000`)

Lebih nyaman lihat hasil scan di browser sambil klik tombol **Salin Prompt** untuk AI Agent? Cukup jalankan:

```bash
# Buka dashboard lokal di http://localhost:3000
techsoe-sentinel dashboard --open

# Atau langsung scan lalu buka dashboard:
techsoe-sentinel scan . --dashboard --open
```

Dashboard lokal akan otomatis sinkron dengan terminal setiap kali kamu menjalankan `scan` atau `verify`, lengkap dengan keterangan error, bukti kode (secret disensor otomatis), dan **tombol 1-klik Salin Prompt siap tempel** untuk Cursor, Codex, Claude Code, Google Antigravity, dan Universal Agent.

### Langkah 7 — Lihat atau Ekspor Laporan Terakhir (`report`)

```bash
techsoe-sentinel report --format terminal
techsoe-sentinel report --format json --output laporan.json
techsoe-sentinel report --format sarif --output laporan.sarif
```

### Langkah 8 — Lihat Semua Aturan Keamanan (`rules`)

```bash
# Lihat seluruh 32 aturan keamanan
techsoe-sentinel rules list

# Filter aturan khusus PHP dengan minimal severity High
techsoe-sentinel rules list --language php --severity high

# Validasi semua file YAML rules
techsoe-sentinel rules validate
```

---

## Cheat Sheet Perintah Cepat

| Perintah | Kegunaan |
|---|---|
| `techsoe-sentinel init` | Membuat konfigurasi `techsoe-sentinel.yaml` di proyek |
| `techsoe-sentinel scan .` | Memindai folder proyek saat ini |
| `techsoe-sentinel explain TSS-DB-001` | Menjelaskan detail rule & cara memperbaikinya |
| `techsoe-sentinel remediate --agent cursor` | Membuat prompt perbaikan untuk AI coding agent |
| `techsoe-sentinel verify` | Scan ulang untuk memastikan perbaikan benar-benar aman |
| `techsoe-sentinel verify --history` | Melihat riwayat hasil verifikasi sebelumnya |
| `techsoe-sentinel dashboard --open` | Membuka dashboard lokal di `http://localhost:3000` (sinkron dengan terminal + tombol copy prompt AI) |
| `techsoe-sentinel report --format json` | Mengekspor laporan scan terakhir ke JSON / SARIF |
| `techsoe-sentinel rules list` | Menampilkan daftar 32 aturan keamanan `TSS-*` |
| `techsoe-sentinel --version` | Mengecek versi TechSoe Sentinel |

---

## Jaminan Privasi & Keamanan

- **100% Lokal (Privacy-First):** Kode kamu tidak dikirim ke server luar mana pun secara default (`allow_external_ai: false`).
- **Sensor Secret Otomatis:** Password / API key yang ditemukan otomatis disamarkan di laporan (`redact_secrets: true`).
- **Tidak Mengubah Kode Sembarangan:** Proses `scan` hanya membaca kode (read-only).
- **Anti `PASS` Palsu:** Kalau scanner gagal atau belum terpasang, TechSoe Sentinel tidak akan pernah meloloskan scan secara diam-diam.

---

## Dokumentasi Lengkap (Untuk Kontributor & Advanced Users)

- [Product Requirements Document (PRD v2.0)](docs/PRD.md)
- [Architecture](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [CLI Reference](docs/cli-reference.md)
- [Security Rules Guide](docs/security-rules.md)
- [AI Coding Agent Integration](docs/ai-integration.md)
- [Detection Evaluation & Benchmark](docs/benchmark.md)
- [OWASP / CWE / NIST Standards Mapping](standards/owasp/owasp-mapping.md)

## Contributing, Security & License

- Panduan kontribusi: [CONTRIBUTING.md](CONTRIBUTING.md)
- Kode etik komunitas: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Pelaporan celah keamanan: [SECURITY.md](SECURITY.md)
- Lisensi: [MIT License](LICENSE)
