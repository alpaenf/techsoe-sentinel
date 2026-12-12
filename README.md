# TECHSOE SENTINEL

### Security Scanner & AI Remediation Toolkit

[![CI](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/alpaenf/techsoe-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.1.0-informational.svg)](CHANGELOG.md)

> *"Detect Vulnerabilities. Fix Securely. Verify Everything."*

**A Security Product by [TechSoe](https://techsoe.com)**  
**Developed by:** [Alfaen](https://alfaen.techsoe.com)  
**Core Language:** Rust  
**License:** MIT

---

## Overview

**TechSoe Sentinel** adalah open-source security toolkit berbasis Rust yang membantu developer mendeteksi, menganalisis, memperbaiki, dan memverifikasi kerentanan keamanan pada source code dan konfigurasi aplikasi langsung dari terminal.

### Core Capabilities

1. **Standardized Security Rules Engine (`32` rules `TSS-*`)** — Aturan keamanan berbasis YAML yang merujuk pada **OWASP ASVS 5.0.0**, **OWASP Top 10 (2021)**, **MITRE CWE**, dan **NIST SSDF**, mencakup PHP, JavaScript, TypeScript, dan Python.
2. **Modular Security Scanner Engine** — Adapter terintegrasi untuk **Semgrep** (SAST), **Gitleaks** (Secret Detection), dan **Trivy** (SCA Dependency Scanning) dengan normalisasi temuan, fingerprinting deterministik, klasifikasi severity, redaksi secret otomatis, dan garansi **tanpa status `PASS` palsu** ketika scanner gagal/tidak tersedia.
3. **Local AI Remediation Engine** — Menghasilkan instruksi perbaikan terstruktur secara **100% lokal** (tanpa mengirim source code ke API eksternal) untuk **Universal**, **OpenAI Codex**, **Cursor**, **Claude Code**, dan **Google Antigravity** pada mode `suggest`, `assisted`, atau `autonomous`.
4. **Automated Verification Engine** — Re-scan otomatis, perbandingan temuan baseline vs. pasca-perbaikan (`resolved`, `remaining`, `newly_introduced`), eksekutor regression test opsional (`--test-cmd`), status verifikasi ketat (`VERIFIED`, `PARTIALLY_VERIFIED`, `NOT_RESOLVED`, `VERIFICATION_FAILED`), serta riwayat remediasi.
5. **Structured Reporting** — Laporan Terminal, JSON terstruktur, dan **SARIF 2.1.0** (siap untuk GitHub Code Scanning).

---

## Quickstart Workflow

```bash
# 1. Initialize techsoe-sentinel.yaml in your project
techsoe-sentinel init

# 2. Scan source code (Terminal or JSON output)
techsoe-sentinel scan .
techsoe-sentinel scan . --language php --format json

# 3. Inspect detailed guidance & standards for a specific rule
techsoe-sentinel explain TSS-DB-001

# 4. Generate AI remediation instructions for your preferred coding agent
techsoe-sentinel remediate --agent codex --mode assisted
techsoe-sentinel remediate --agent antigravity --output remediation.md

# 5. Re-scan and verify fixes (with optional regression test command)
techsoe-sentinel verify --test-cmd "cargo test"
techsoe-sentinel verify --history

# 6. Export or view the latest structured security report
techsoe-sentinel report --format json

# 7. Browse or validate YAML security rules
techsoe-sentinel rules list
techsoe-sentinel rules validate
```

---

## Installation

Lihat panduan instalasi lengkap (Cargo, GitHub Releases untuk Windows/Linux/macOS, build dari source, serta instalasi opsional Semgrep & Gitleaks) di [docs/installation.md](docs/installation.md).

```bash
# Build from source
cargo build --release
```

---

## Architecture & Repository Structure

```text
techsoe-sentinel/
├── .github/workflows/    # CI (fmt, clippy, cross-OS test) & Release builds
├── agents/               # AI coding agent instruction templates (5 agents)
├── crates/
│   ├── techsoe-sentinel-core/          # Domain models, config, discovery, report schema
│   ├── techsoe-sentinel-rules/         # YAML security rules parser & TSS-* validator
│   ├── techsoe-sentinel-scanners/      # Semgrep & Gitleaks adapters, normalization, redaction
│   ├── techsoe-sentinel-remediation/   # Local AI remediation generator & 5 agent renderers
│   ├── techsoe-sentinel-verification/  # Re-scan diffing, regression runner & history
│   └── techsoe-sentinel-report/        # Terminal & JSON report formatters
├── docs/                 # PRD v2.0, Architecture, CLI Reference, Rules, Benchmark
├── integrations/         # Semgrep YAML rules & Gitleaks config
├── rules/                # 32 standardized YAML security rules (TSS-*)
├── standards/            # OWASP, CWE, and NIST SSDF reference mappings
├── src/                  # Rust CLI entrypoint (Clap)
└── tests/                # Fixtures, integration tests & verification regression tests
```

---

## Documentation

- [Product Requirements Document (PRD v2.0)](docs/PRD.md)
- [Architecture](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [CLI Reference](docs/cli-reference.md)
- [Security Rules Guide](docs/security-rules.md)
- [AI Coding Agent Integration](docs/ai-integration.md)
- [Detection Evaluation & Benchmark](docs/benchmark.md)
- [Standards Mappings](standards/owasp/owasp-mapping.md)

## Privacy & Safety Guarantees

- **Local-First Privacy:** Source code tidak pernah dikirim ke server eksternal secara default (`allow_external_ai: false`).
- **Automatic Secret Redaction:** Kredensial yang terdeteksi otomatis disamarkan (`redact_secrets: true`).
- **No False PASS:** Kegagalan atau ketidaksediaan scanner menghasilkan status `INCOMPLETE` / `VERIFICATION_FAILED` (exit code `2`).
- **Read-Only Scanning:** Scanner tidak mengubah source code pengguna.

## Contributing & Security

- Panduan kontribusi: [CONTRIBUTING.md](CONTRIBUTING.md)
- Kode etik komunitas: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Kebijakan pelaporan celah keamanan: [SECURITY.md](SECURITY.md)

## License

Licensed under the [MIT License](LICENSE).
