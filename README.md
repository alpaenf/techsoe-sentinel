# TECHSOE SENTINEL

### Security Scanner & AI Remediation Toolkit

> *"Detect Vulnerabilities. Fix Securely. Verify Everything."*

**A Security Product by [TechSoe](https://techsoe.com)**  
**Developed by:** [Alfaen](https://alfaen.techsoe.com)  
**Status:** Development Planning (`v0.1.0` Planned MVP)  
**Core Language:** Rust  
**License:** MIT

---

## Overview

**TechSoe Sentinel** adalah open-source security toolkit yang dikembangkan oleh TechSoe untuk membantu developer mendeteksi, menganalisis, memperbaiki, dan memverifikasi kerentanan keamanan pada source code, dependency, API, serta konfigurasi aplikasi.

TechSoe Sentinel menggabungkan tiga kemampuan utama:

1. **Security Rules Engine** — Aturan keamanan berbasis YAML yang merujuk pada standar internasional (OWASP ASVS, OWASP Top 10, MITRE CWE, NIST SSDF).
2. **Automated Security Scanner** — Integrasi pemindaian otomatis melalui scanner adapters (Semgrep, Gitleaks, Trivy, dan OWASP ZAP pada tahap lanjutan).
3. **AI Remediation & Verification Engine** — Menghasilkan instruksi perbaikan terstruktur untuk AI coding agents (OpenAI Codex, Cursor, Claude Code, Google Antigravity) sekaligus memverifikasi hasil perbaikan melalui re-scan.

TechSoe Sentinel tetap dapat digunakan secara lokal tanpa AI dan tidak mengirimkan source code ke server eksternal secara default.

## Documentation

- [Product Requirements Document (PRD v2.0)](docs/PRD.md)
- [Architecture](docs/architecture.md)
- [Installation Guide](docs/installation.md)
- [CLI Reference](docs/cli-reference.md)
- [Security Rules Specification](docs/security-rules.md)
- [AI Coding Agent Integration](docs/ai-integration.md)

## Planned CLI Usage

```bash
techsoe-sentinel init
techsoe-sentinel scan .
techsoe-sentinel explain TSS-DB-001
techsoe-sentinel remediate --agent codex
techsoe-sentinel verify
techsoe-sentinel report --format json
```

## Repository Structure

```text
techsoe-sentinel/
├── .github/        # Workflows, issue & PR templates
├── docs/           # PRD and technical documentation
├── rules/          # YAML security rules (TSS-*)
├── standards/      # OWASP, CWE, NIST mappings
├── integrations/   # Semgrep, Gitleaks, Trivy, ZAP configs
├── agents/         # AI coding agent instruction templates
├── crates/         # Rust workspace crates
├── src/            # CLI binary entrypoint
└── tests/          # Fixtures, integration & regression tests
```

## Contributing & Security

- Panduan kontribusi: [CONTRIBUTING.md](CONTRIBUTING.md)
- Kode etik komunitas: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Kebijakan pelaporan keamanan: [SECURITY.md](SECURITY.md)

## License

Licensed under the [MIT License](LICENSE).
