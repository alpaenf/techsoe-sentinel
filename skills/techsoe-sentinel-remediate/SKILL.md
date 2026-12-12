---
name: techsoe-sentinel-remediate
description: Secure vulnerability remediation workflow following TechSoe Sentinel standards. Use when fixing security findings from TechSoe Sentinel, Semgrep, Gitleaks, Trivy, or manual audits while preserving business logic, adding regression tests, and running post-fix verification.
---

# TechSoe Sentinel — Secure Vulnerability Remediation Skill

Use this workflow whenever fixing one or more security vulnerabilities in a repository.

## Mandatory Safety & Permission Boundaries

1. **Preserve Business Logic**: Never refactor unrelated code, alter public APIs, or change business rules outside the vulnerable path.
2. **Never Suppress or Cheat**: Do not disable scanner rules, add blind ignore comments, or weaken security checks to silence alerts.
3. **Protect Secrets**: Move hardcoded credentials to environment variables or a secret manager, never commit real keys in tests or fixtures, and remind the developer to rotate any exposed credential.
4. **Respect Remediation Mode**:
   - `suggest`: Explain the fix and show safe code snippets **without modifying files**.
   - `assisted`: Propose minimal, reviewable diffs and confirm before finalizing.
   - `autonomous`: Keep changes isolated under version control, run tests, and require `techsoe-sentinel verify` to succeed.

## Step-by-Step Remediation Procedure

1. **Inspect Finding Context**:
   - Read the exact file and surrounding lines around the finding location (`file:line`).
   - Identify untrusted input sources, sinks, and existing framework security helpers already used in the project.
2. **Apply Standards-Based Minimal Fix**:
   - SQL Injection (`TSS-DB-001`): Replace string concatenation/interpolation with parameterized queries / prepared statements.
   - XSS (`TSS-XSS-001`): Apply context-aware output encoding (`htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`, `textContent`, template auto-escaping).
   - Command Injection (`TSS-CMD-001`): Replace shell strings with argument arrays (`shell=False`, `execFile`/`spawn`, strict allowlists).
   - Secrets (`TSS-SEC-001`/`002`): Externalize to env vars / secret manager and rotate credentials.
   - Weak Crypto (`TSS-CRY-001`/`002`): Use Argon2id/bcrypt for passwords, SHA-256/SHA-3 for integrity, and CSPRNG (`random_bytes`, `secrets`, `crypto.randomBytes`) for tokens.
   - Path Traversal (`TSS-INP-001`): Canonicalize path and enforce base-directory prefix containment.
3. **Add Targeted Security Regression Tests**:
   - Write at least one test verifying malicious payloads (e.g., `' OR '1'='1`, `<script>alert(1)</script>`, `../etc/passwd`, forged JWT) are safely neutralized or rejected.
   - Run the project's existing test suite to confirm zero functional regressions.
4. **Verify Everything**:
   - Run `techsoe-sentinel verify` (if installed) or re-inspect all modified files via `git diff`.
   - Never declare a finding `VERIFIED` unless re-scanning and regression tests actually ran and passed.
