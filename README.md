# TECHSOE SENTINEL

### Security Scanner & AI Remediation Toolkit

[![CI](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.1.0-informational.svg)](CHANGELOG.md)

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

## Cara Install (Step-by-Step untuk Pemula)

Pilih **Cara 1** kalau mau paling cepat (tanpa install Rust), atau **Cara 2** kalau ingin build sendiri dari source code.

### Cara 1: Download Langsung dari GitHub Releases (Paling Mudah)

Tidak perlu install bahasa pemrograman Rust. Cukup download file programnya lalu jalankan!

#### A. Pengguna Windows (PowerShell)

1. Buka halaman **[GitHub Releases](https://github.com/alpaenf/techsoe-sentinel/releases/latest)**.
2. Download file yang berakhiran **`x86_64-pc-windows-msvc.zip`**.
3. Klik kanan file `.zip` tersebut → pilih **Extract All...** (misalnya ekstrak ke `C:\tools\techsoe-sentinel`).
4. Buka **PowerShell** (tekan tombol Windows, ketik `PowerShell`, lalu Enter).
5. Masuk ke folder hasil ekstrak dan coba cek versinya:

```powershell
cd C:\tools\techsoe-sentinel
.\techsoe-sentinel.exe --version
```

Kalau muncul tulisan `techsoe-sentinel 0.1.0`, berarti **BERHASIL!**

> **Tips Opsional (supaya bisa dipanggil dari folder mana saja tanpa `.\`):**  
> Jalankan perintah ini sekali saja di PowerShell, lalu tutup dan buka ulang PowerShell:
> ```powershell
> [Environment]::SetEnvironmentVariable("Path", $env:Path + ";C:\tools\techsoe-sentinel", "User")
> ```
> Setelah buka ulang terminal, kamu cukup ketik `techsoe-sentinel --version` dari folder mana pun.

---

#### B. Pengguna macOS / Linux (Terminal)

1. Buka halaman **[GitHub Releases](https://github.com/alpaenf/techsoe-sentinel/releases/latest)** dan download arsip sesuai komputer kamu:
   - **macOS Apple Silicon (M1/M2/M3/M4):** `aarch64-apple-darwin.tar.gz`
   - **macOS Intel:** `x86_64-apple-darwin.tar.gz`
   - **Linux x86_64 (PC/Laptop/VPS umum):** `x86_64-unknown-linux-gnu.tar.gz`
   - **Linux ARM64:** `aarch64-unknown-linux-gnu.tar.gz`
2. Buka **Terminal**, masuk ke folder Downloads, ekstrak, dan tes jalankan:

```bash
cd ~/Downloads
tar -xzf techsoe-sentinel-*.tar.gz
cd techsoe-sentinel-*/
chmod +x techsoe-sentinel
./techsoe-sentinel --version
```

> **Tips Opsional (supaya bisa dipanggil dari folder mana saja):**
> ```bash
> sudo cp techsoe-sentinel /usr/local/bin/
> techsoe-sentinel --version
> ```

---

### Cara 2: Build dari Source Code (Kalau Punya Git & Rust)

Kalau kamu suka compile sendiri dari source code:

**1. Pastikan Rust sudah terpasang.** Cek dengan mengetik:
```bash
rustc --version
```
Kalau muncul error *"not recognized / command not found"*, pasang Rust dulu lewat **[rustup.rs](https://rustup.rs/)**:
- **Windows:** Jalankan `winget install Rustlang.Rustup` di PowerShell (atau download installer dari https://rustup.rs/), lalu tutup dan buka ulang terminal.
- **macOS / Linux:**
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  ```

**2. Download kode dan compile:**
```bash
git clone https://github.com/alpaenf/techsoe-sentinel.git
cd techsoe-sentinel
cargo build --release
```

**3. Tes hasil compile:**
- **Windows:** `.\target\release\techsoe-sentinel.exe --version`
- **macOS / Linux:** `./target/release/techsoe-sentinel --version`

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
