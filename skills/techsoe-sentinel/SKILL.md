---
name: techsoe-sentinel
description: Security scanner, OWASP/CWE code audit, AI-assisted vulnerability remediation, and mandatory verification workflow powered by TechSoe Sentinel. Use when scanning source code for security vulnerabilities, auditing PHP/JS/TS/Python applications before deployment, fixing reported security findings, or verifying security fixes.
---

# TechSoe Sentinel — Security Scanner & AI Remediation Skill

> *"Detect Vulnerabilities. Fix Securely. Verify Everything."*  
> A Security Product by **TechSoe** (https://techsoe.com) • Repository: `alpaenf/techsoe-sentinel`

## When to Use This Skill

Activate this skill whenever the user asks to:
- Scan or audit a codebase for security vulnerabilities (SAST, hardcoded secrets, vulnerable dependencies, insecure configurations).
- Perform a pre-deployment security check on PHP, JavaScript, TypeScript, or Python projects.
- Explain, fix, or verify security vulnerabilities mapped to OWASP ASVS 5.0.0, OWASP Top 10 (2021), MITRE CWE, or NIST SSDF.
- Launch the TechSoe Sentinel local dashboard (`localhost:3000`).

## Step 1 — Detect Execution Mode (CLI vs. Direct Agent Audit)

First, check if the `techsoe-sentinel` CLI is installed in the user's terminal:

```bash
techsoe-sentinel --version
```

### Mode A: `techsoe-sentinel` CLI is Available (Preferred — Deterministic Scanning)

1. **Initialize** (only if `techsoe-sentinel.yaml` does not exist and user wants config):
   ```bash
   techsoe-sentinel init
   ```
2. **Run Security Scan**:
   ```bash
   techsoe-sentinel scan . --format json
   ```
   - Exit code `0`: Clean or below severity threshold.
   - Exit code `1`: Vulnerabilities detected meeting `fail_on_severity`.
   - Exit code `2`: **INCOMPLETE** (a scanner such as Semgrep or Gitleaks is missing/failed). **NEVER claim the scan passed when exit code is `2`** — report the exact missing scanner and how to install it.
3. **Explain Specific Rules**:
   ```bash
   techsoe-sentinel explain <TSS-RULE-ID>
   ```
4. **Generate Structured Remediation Instructions**:
   ```bash
   techsoe-sentinel remediate --agent universal --mode assisted
   ```
5. **Verify After Fixing (Mandatory)**:
   ```bash
   techsoe-sentinel verify
   ```
   - Optional regression test execution: `techsoe-sentinel verify --test-cmd "<project test command>"`
6. **Optional Local Dashboard**:
   ```bash
   techsoe-sentinel dashboard --port 3000 --open
   ```

### Mode B: `techsoe-sentinel` CLI is Not Installed (Direct Standards-Based Audit)

If `techsoe-sentinel` is not yet installed, perform a structured, evidence-based security audit across the project's source files and configurations using the TechSoe Sentinel `TSS-*` ruleset below, and optionally inform the user they can install the deterministic CLI scanner in one line:
- Windows: `irm https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.ps1 | iex`
- macOS/Linux: `curl -fsSL https://raw.githubusercontent.com/alpaenf/techsoe-sentinel/main/scripts/install.sh | sh`

## TechSoe Sentinel Core Ruleset Checklist (`TSS-*`)

Inspect code systematically across these high-impact areas:

| Area | Rule IDs | What to Check |
|---|---|---|
| **Database Security** | `TSS-DB-001..003` | SQL Injection (`CWE-89`), NoSQL Injection (`CWE-943`), disabled DB TLS (`CWE-319`) |
| **Input Validation & Injection** | `TSS-XSS-001`, `TSS-CMD-001`, `TSS-INP-001..006` | Reflected/DOM XSS (`CWE-79`), OS Command Injection (`CWE-78`), Path Traversal (`CWE-22`), Insecure Deserialization (`CWE-502`), `eval()` (`CWE-95`), XXE (`CWE-611`), SSTI (`CWE-1336`), Unrestricted File Upload (`CWE-434`) |
| **Authentication & Sessions** | `TSS-AUTH-001..004` | Unverified JWT (`CWE-347`), Plaintext Password storage/comparison (`CWE-256`), Insecure Cookie flags (`CWE-614`), Hardcoded Default Admin Credentials (`CWE-798`) |
| **Authorization** | `TSS-AUTHZ-001..003` | IDOR / Missing Object-Level Authorization (`CWE-639`), Mass Assignment (`CWE-915`), Open Redirect (`CWE-601`) |
| **Secrets Management** | `TSS-SEC-001..002` | Hardcoded API keys/tokens/DB passwords (`CWE-798`), Committed Private Keys (`CWE-321`) |
| **Cryptography** | `TSS-CRY-001..003` | Weak hashes MD5/SHA-1 (`CWE-328`), Non-CSPRNG tokens (`CWE-338`), Disabled TLS cert verification (`CWE-295`) |
| **API & Configuration** | `TSS-API-001..004`, `TSS-CFG-001`, `TSS-INF-001`, `TSS-LOG-001` | Wildcard CORS (`CWE-942`), SSRF (`CWE-918`), Disabled CSRF (`CWE-352`), Production GraphQL Introspection (`CWE-200`), Debug Mode enabled (`CWE-489`), Root Docker container (`CWE-250`), Sensitive Data in Logs (`CWE-532`) |
| **Dependencies** | `TSS-DEP-001..002` | Known CVEs in lockfiles (`CWE-1395`, `CWE-1104`) |

## Strict Reporting & Safety Rules

1. **Always cite exact evidence**: Every finding MUST include `Rule ID`, `Severity` (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`), `Confidence` (`HIGH`/`MEDIUM`/`LOW`), `file:line`, CWE/OWASP reference, security impact, and concrete fix guidance.
2. **Never print raw secrets**: Redact any discovered API key, password, or private key (e.g., `demo****88` or `[REDACTED]`).
3. **Never claim certification or false PASS**: Automated or AI-assisted scanning does not guarantee full OWASP compliance or zero remaining vulnerabilities.
4. **Preserve business logic during fixes**: Only modify the vulnerable code path, add regression tests, and verify after fixing.
