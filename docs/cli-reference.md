# CLI Reference

> Status: Phase 4 MVP Core Complete (`v0.1.0`)  
> Reference: [PRD.md](./PRD.md)

## Global Options

- `--no-banner` — Menyembunyikan startup banner TechSoe Sentinel
- `--config <FILE>` — Menggunakan file konfigurasi YAML kustom
- `-v, --verbose` — Mengaktifkan diagnostic logging
- `-V, --version` — Menampilkan versi produk

## Commands

| Command | Phase Status | Description |
|---|---|---|
| `techsoe-sentinel init [PATH] [--force]` | Active (Phase 1) | Membuat `techsoe-sentinel.yaml` dengan deteksi bahasa otomatis |
| `techsoe-sentinel scan [PATH] [--language LANG] [--format terminal\|json\|sarif] [--output FILE] [--fail-on SEV]` | Active | Menjalankan Project Discovery, Semgrep (SAST), Gitleaks (Secrets), Trivy (SCA), normalisasi, klasifikasi severity, dan menyimpan laporan |
| `techsoe-sentinel explain <RULE_ID> [--json]` | Active (Phase 1) | Menjelaskan kerentanan, standar, remediasi, dan verifikasi berdasarkan Rule ID (`TSS-DB-001`) |
| `techsoe-sentinel dashboard [--port 3000] [--open]` | Active | Menjalankan dashboard web lokal (`http://localhost:3000`) yang sinkron otomatis dengan hasil scan/verify terminal beserta tombol 1-klik salin prompt AI |
| `techsoe-sentinel report --format <terminal\|json\|sarif> [--input FILE] [--output FILE]` | Active | Menampilkan atau mengekspor laporan scan terakhir ke Terminal, JSON, atau SARIF 2.1.0 |
| `techsoe-sentinel rules list [--language] [--category] [--severity] [--json]` | Active (Phase 1) | Menampilkan daftar security rules dengan filter |
| `techsoe-sentinel rules validate` | Active (Phase 1) | Memvalidasi seluruh file YAML rules terhadap schema `TSS-*` |
| `techsoe-sentinel rules update` | Planned | Memperbarui ruleset dari sumber resmi |
| `techsoe-sentinel remediate --agent <AGENT> [--mode] [--rule] [--severity] [--json] [--output]` | Active (Phase 3) | Menghasilkan instruksi perbaikan terstruktur untuk Universal, Codex, Cursor, Claude Code, atau Google Antigravity |
| `techsoe-sentinel verify [PATH] [--baseline FILE] [--test-cmd CMD] [--format terminal\|json] [--history]` | Active (Phase 4) | Memindai ulang, membandingkan temuan sebelum/sesudah, menjalankan regression test opsional, dan mencatat riwayat verifikasi |

## Exit Codes (`scan` & `verify`)

- `0` — `scan`: bersih/di bawah threshold tanpa scanner failure. `verify`: `VERIFIED`.
- `1` — `scan`: temuan melewati `fail_on_severity`. `verify`: `PARTIALLY_VERIFIED` atau `NOT_RESOLVED`.
- `2` — `scan`: `INCOMPLETE` (scanner gagal/tidak tersedia). `verify`: `VERIFICATION_FAILED` (scanner gagal, regression test gagal, atau muncul kerentanan baru).
