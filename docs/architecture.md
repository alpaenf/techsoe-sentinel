# TechSoe Sentinel Architecture

> Status: Planning (v0.1.0 MVP)  
> Reference: [PRD.md](./PRD.md)

## Architecture Layers

1. **CLI Interface Layer** (`src/main.rs`) — Entry point CLI berbasis Rust.
2. **Configuration & Project Discovery Layer** (`crates/techsoe-sentinel-core`) — Model domain inti, konfigurasi project, dan penemuan file/bahasa.
3. **Security Rules Engine** (`crates/techsoe-sentinel-rules`) — Parser dan validator aturan keamanan berbasis YAML (`TSS-*`).
4. **Scanner Adapter Layer** (`crates/techsoe-sentinel-scanners`) — Adapter untuk Semgrep, Gitleaks, Trivy, dan OWASP ZAP, serta normalisasi temuan.
5. **AI Remediation Layer** (`crates/techsoe-sentinel-remediation`) — Generator instruksi perbaikan untuk AI coding agents (Universal, Codex, Cursor, Claude Code, Google Antigravity).
6. **Verification Layer** (`crates/techsoe-sentinel-verification`) — Re-scan, perbandingan temuan sebelum/sesudah, dan status verifikasi.
7. **Reporting Layer** (`crates/techsoe-sentinel-report`) — Formatter laporan Terminal, JSON, dan SARIF.
