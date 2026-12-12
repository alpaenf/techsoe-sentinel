# CLI Reference

> Status: Phase 3 AI Remediation Active (`v0.1.0`)  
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
| `techsoe-sentinel scan [PATH] [--language LANG] [--format terminal\|json] [--output FILE] [--fail-on SEV]` | Active (Phase 2) | Menjalankan Project Discovery, Semgrep (SAST), Gitleaks (Secrets), normalisasi, klasifikasi severity, dan menyimpan laporan |
| `techsoe-sentinel explain <RULE_ID> [--json]` | Active (Phase 1) | Menjelaskan kerentanan, standar, remediasi, dan verifikasi berdasarkan Rule ID (`TSS-DB-001`) |
| `techsoe-sentinel report --format <terminal\|json> [--input FILE] [--output FILE]` | Active (Phase 2) | Menampilkan atau mengekspor laporan scan terakhir (`.techsoe-sentinel/reports/latest-scan.json`) |
| `techsoe-sentinel rules list [--language] [--category] [--severity] [--json]` | Active (Phase 1) | Menampilkan daftar security rules dengan filter |
| `techsoe-sentinel rules validate` | Active (Phase 1) | Memvalidasi seluruh file YAML rules terhadap schema `TSS-*` |
| `techsoe-sentinel rules update` | Planned | Memperbarui ruleset dari sumber resmi |
| `techsoe-sentinel remediate --agent <AGENT> [--mode] [--rule] [--severity] [--json] [--output]` | Active (Phase 3) | Menghasilkan instruksi perbaikan terstruktur untuk Universal, Codex, Cursor, Claude Code, atau Google Antigravity |
| `techsoe-sentinel verify` | Planned (Phase 4) | Memindai ulang dan memverifikasi hasil perbaikan |

## Exit Codes (`scan`)

- `0` — Semua scanner aktif berhasil dan tidak ada temuan yang melewati `fail_on_severity`.
- `1` — Ditemukan kerentanan dengan severity >= `fail_on_severity`.
- `2` — Scan tidak lengkap (salah satu scanner gagal atau tidak tersedia) — tidak pernah menghasilkan status `PASS` palsu.
