# TechSoe Sentinel Architecture

> Version: `0.1.0`  
> Reference: [PRD.md](./PRD.md)

## High-Level Data Flow

```mermaid
flowchart LR
    CLI["CLI Layer (src/)"] --> CFG["Config & Discovery (core)"]
    CLI --> RULES["YAML Rules Engine (rules)"]
    CFG --> ORCH["Scanner Orchestrator (scanners)"]
    RULES --> ORCH
    ORCH --> SEM["Semgrep Adapter"]
    ORCH --> GIT["Gitleaks Adapter"]
    SEM --> NORM["Normalization & Redaction"]
    GIT --> NORM
    NORM --> REP["SecurityReport (report)"]
    REP --> REM["AI Remediation Engine (remediation)"]
    REP --> VER["Verification Engine (verification)"]
    ORCH --> VER
```

## Workspace Crates

| Crate | Responsibility |
|---|---|
| `techsoe-sentinel` (`src/`) | CLI interface (`clap`), logging (`tracing`), exit code enforcement (`0`, `1`, `2`) |
| `techsoe-sentinel-core` | Domain models (`Severity`, `Confidence`, `Language`, `Finding`, `SecurityReport`), YAML config (`techsoe-sentinel.yaml`), project discovery (`ignore` + `globset`), official branding |
| `techsoe-sentinel-rules` | `TSS-*` YAML rule parser (`serde_yaml_ng`), schema validator, duplicate detection, language/category/severity filtering |
| `techsoe-sentinel-scanners` | Extensible `ScannerAdapter` trait, `ScannerOrchestrator`, `SemgrepAdapter`, `GitleaksAdapter`, FNV-1a fingerprinting, secret redaction, `RuleEngine` enrichment |
| `techsoe-sentinel-remediation` | Local `RemediationPlan` generator, mode safety boundaries (`suggest`/`assisted`/`autonomous`), category-aware regression test recommendations, 5 agent renderers |
| `techsoe-sentinel-verification` | Re-scan diffing (`resolved`/`remaining`/`newly_introduced`), safe opt-in regression test runner (`--test-cmd`), strict `VerificationStatus`, append-only remediation history |
| `techsoe-sentinel-report` | Human-readable Terminal formatter and structured JSON report persistence |

## Reliability & Safety Invariants

1. **No False PASS:** Any enabled scanner returning `Unavailable` or `Failed` forces `ScanOutcome::Incomplete` (`scan` exit code `2`) and `VerificationStatus::VerificationFailed` (`verify` exit code `2`).
2. **Extensible Adapters:** Adding future scanners (Trivy, OWASP ZAP) only requires implementing `ScannerAdapter` and registering it in `ScannerOrchestrator`.
3. **Zero Implicit Network / Code Execution:** Scanning and remediation run offline locally; regression test commands execute only when explicitly passed via `--test-cmd` without invoking a shell interpreter.
