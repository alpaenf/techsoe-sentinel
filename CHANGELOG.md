# Changelog

All notable changes to **TechSoe Sentinel** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-12

### Added
- **Local Web Dashboard (`techsoe-sentinel dashboard` & `scan --dashboard`)**:
  - New `techsoe-sentinel-dashboard` crate serving a localhost-only (`127.0.0.1:3000`) web UI embedded directly inside the Rust binary (zero Node.js/cloud dependencies).
  - Modern professional white & bright-blue UI using **Plus Jakarta Sans** + **JetBrains Mono**, live auto-syncing with `.techsoe-sentinel/reports/` terminal scan & verification files.
  - Displays scanner status/error guidance, interactive severity filtering, finding details with redacted code evidence, verification & remediation history, and 1-click ready-to-paste AI remediation prompts (`/api/remediate`) for Cursor, OpenAI Codex, Claude Code, Google Antigravity, and Universal agents.
- **Agent Skills (`skills/*/SKILL.md`)**:
  - Standard `skills.sh` compatible skills (`techsoe-sentinel`, `techsoe-sentinel-remediate`, `techsoe-sentinel-review`) installable via `npx skills add alpaenf/techsoe-sentinel`.
- **1-Line Cross-Platform Installers & Portable Discovery**:
  - Pure 7-bit ASCII 1-line installers (`scripts/install.ps1` for Windows PowerShell & `scripts/install.sh` for macOS/Linux) with automatic PATH setup.
  - Portable `rules/` and `integrations/` auto-discovery relative to executable and `~/.techsoe-sentinel/` so the CLI works seamlessly from any external project directory.

## [0.1.0] - 2026-12-12

### Added
- **Phase 5 & `Should` Requirements (`FR-011`, `FR-012`) — Public Release `v0.1.0`**:
  - Expanded built-in security ruleset to **32 validated `TSS-*` rules** (including Dependency Security `TSS-DEP-001` & `TSS-DEP-002`).
  - Added **Trivy SCA Adapter** (`techsoe-sentinel-scanners`) with `integrations/trivy/trivy.yaml` for dependency CVE scanning (`FR-011`).
  - Added **SARIF 2.1.0** report formatter (`techsoe-sentinel-report`, `scan --format sarif`, `report --format sarif`) compatible with GitHub Code Scanning (`FR-012`).
  - Complete Semgrep integration rules (`integrations/semgrep/`) and Gitleaks configuration (`integrations/gitleaks/gitleaks.toml`) backing all 30 rules.
  - International security standards mappings under `standards/` (OWASP ASVS 5.0.0, OWASP Top 10 2021, MITRE CWE, NIST SSDF 1.1).
  - GitHub Actions CI workflow (`.github/workflows/ci.yml`: `rustfmt`, `clippy`, Windows/Linux/macOS tests, CLI rules validation) and cross-platform Release workflow (`.github/workflows/release.yml` for Windows x86_64, Linux x86_64/ARM64, macOS ARM64/x86_64 with SHA256 checksums).
  - Complete public release documentation (`README.md`, `docs/architecture.md`, `docs/installation.md`, `docs/security-rules.md`, `docs/benchmark.md`) and `crates.io` package metadata.
- **Phase 4 — Verification Engine**:
  - Re-scan verification engine (`techsoe-sentinel-verification`) comparing baseline vs. post-fix findings (`resolved`, `remaining`, `newly_introduced`).
  - Strict verification status determination (`VERIFIED`, `PARTIALLY_VERIFIED`, `NOT_RESOLVED`, `VERIFICATION_FAILED`) that never reports `VERIFIED` on scanner failure, regression test failure, or newly introduced vulnerabilities.
  - Safe, opt-in regression test command runner (`--test-cmd`, direct argv execution without shell interpolation).
  - Persistent verification report (`.techsoe-sentinel/reports/latest-verification.json`) and append-only remediation history (`.techsoe-sentinel/reports/verification-history.json`, inspectable via `techsoe-sentinel verify --history`).
  - Unit tests and Phase 4 regression test suite (`tests/regression/verification_tests.rs`).
- **Phase 3 — AI Remediation**:
  - Structured local AI remediation generator (`techsoe-sentinel-remediation`) with safety boundaries for `suggest`, `assisted`, and `autonomous` modes.
  - Tailored instruction renderers and repository templates under `agents/` for **Universal**, **OpenAI Codex**, **Cursor**, **Claude Code**, and **Google Antigravity**.
  - Category-aware regression test recommendations, per-rule verification checklists, rule/severity filtering, JSON export (`--json`), and file output (`--output`) via `techsoe-sentinel remediate`.
  - Unit tests and Phase 3 multi-agent integration tests (`tests/integration/remediation_tests.rs`).
- **Phase 2 — Scanner Engine**:
  - Canonical `SecurityReport`, `ReportMetadata`, `SeverityDistribution`, `ScannerRunSummary`, and `ScanOutcome` (`CLEAN`, `FINDINGS_DETECTED`, `INCOMPLETE`) in `techsoe-sentinel-core`.
  - Extensible `ScannerAdapter` trait and `ScannerOrchestrator` in `techsoe-sentinel-scanners`.
  - `SemgrepAdapter` (SAST) with real Semgrep rules in `integrations/semgrep/` covering SQLi, XSS, Command Injection, Weak Crypto, JWT Verification, Insecure CORS, and Debug Mode across PHP, JS, TS, and Python.
  - `GitleaksAdapter` (Secret Detection) with `integrations/gitleaks/gitleaks.toml` and automatic secret redaction in reports.
  - Finding normalization, deterministic fingerprinting (`tss-f-*`), and automatic enrichment from `RuleEngine`.
  - Terminal and JSON reporting engine in `techsoe-sentinel-report` with persistent `.techsoe-sentinel/reports/latest-scan.json`.
  - Full `scan` and `report` CLI commands with strict non-zero exit codes (`1` for threshold findings, `2` for incomplete/unavailable scanners — never false PASS).
  - Vulnerable multi-language fixtures (`tests/fixtures/vulnerable-app/`) and Phase 2 scanner/report integration tests.
- **Phase 1 — Project Foundation**:
  - Core domain models (`Severity`, `Confidence`, `Language`, `RuleCategory`, `StandardsReference`, `Finding`, `ScannerExecutionStatus`, `VerificationStatus`, `RemediationMode`) and TechSoe Sentinel branding in `techsoe-sentinel-core`.
  - Configuration management (`techsoe-sentinel.yaml`) with privacy-first defaults (`allow_external_ai: false`, `redact_secrets: true`) and validation.
  - Project discovery engine respecting `.gitignore`, custom exclude globs, language filters, and file size bounds.
  - YAML security rules engine (`techsoe-sentinel-rules`) with strict `TSS-*` ID validation, standards verification, automated detection logic enforcement, and duplicate ID checks.
  - 8 initial standards-referenced security rules under `rules/` (`TSS-DB-001`, `TSS-XSS-001`, `TSS-CMD-001`, `TSS-SEC-001`, `TSS-CRY-001`, `TSS-AUTH-001`, `TSS-API-001`, `TSS-CFG-001`).
  - Clap CLI foundation (`init`, `scan`, `explain`, `rules list`, `rules validate`, `rules update`, `remediate`, `verify`, `report`, `--version`, `--no-banner`).
  - Unit tests, integration tests, and multi-language test fixtures (`tests/fixtures/sample-app/`).
- Product Requirements Document (`docs/PRD.md`, Version 2.0).
- Initial repository structure, Rust Cargo workspace skeleton (`v0.1.0`), documentation stubs, and GitHub templates.
