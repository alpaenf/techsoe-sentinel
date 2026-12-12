# CLI Reference

> Status: Phase 1 Foundation Active (`v0.1.0`)  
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
| `techsoe-sentinel scan [PATH] [--language LANG] [--format terminal\|json]` | Discovery + Rules (Phase 1) | Menemukan file/bahasa dan memetakan rules (eksekusi scanner pada Phase 2) |
| `techsoe-sentinel explain <RULE_ID> [--json]` | Active (Phase 1) | Menjelaskan kerentanan, standar, remediasi, dan verifikasi berdasarkan Rule ID (`TSS-DB-001`) |
| `techsoe-sentinel rules list [--language] [--category] [--severity] [--json]` | Active (Phase 1) | Menampilkan daftar security rules dengan filter |
| `techsoe-sentinel rules validate` | Active (Phase 1) | Memvalidasi seluruh file YAML rules terhadap schema `TSS-*` |
| `techsoe-sentinel rules update` | Planned | Memperbarui ruleset dari sumber resmi |
| `techsoe-sentinel remediate --agent <AGENT>` | Planned (Phase 3) | Menghasilkan instruksi perbaikan untuk AI coding agent |
| `techsoe-sentinel verify` | Planned (Phase 4) | Memindai ulang dan memverifikasi hasil perbaikan |
| `techsoe-sentinel report --format <FORMAT>` | Planned (Phase 2) | Menghasilkan laporan keamanan terstruktur |
