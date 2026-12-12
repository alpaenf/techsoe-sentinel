---
name: techsoe-sentinel-review
description: Pre-deployment and Pull Request security review checklist based on TechSoe Sentinel rules (OWASP ASVS 5.0.0, OWASP Top 10 2021, MITRE CWE). Use before merging a PR or deploying an application to production.
---

# TechSoe Sentinel — Pre-Deployment & PR Security Review Skill

Use this skill when reviewing a Pull Request, checking `git diff`, or validating an application right before deployment.

## Review Workflow

1. **Scope Changed Files**: Inspect `git status` and `git diff` (or the target deployment folder) to identify modified source code, dependencies, and configuration files.
2. **Run Automated Checks (if CLI installed)**:
   ```bash
   techsoe-sentinel scan .
   ```
3. **Audit High-Risk Pre-Deployment Controls**:
   - **Secrets & Environment**: No committed `.env`, API keys, DB passwords, or private keys (`TSS-SEC-001`, `TSS-SEC-002`).
   - **Injection Surfaces**: All new SQL/NoSQL queries, HTML outputs, shell calls, template renders, and file paths safely bound/encoded (`TSS-DB-001`, `TSS-XSS-001`, `TSS-CMD-001`, `TSS-INP-001..005`).
   - **Auth & Access Control**: New endpoints verify authentication, object ownership (`TSS-AUTHZ-001`), field allowlists (`TSS-AUTHZ-002`), CSRF (`TSS-API-003`), and secure cookie flags (`TSS-AUTH-003`).
   - **Production Config**: Debug mode disabled (`TSS-CFG-001`), CORS restricted to trusted origins (`TSS-API-001`), TLS verification enabled (`TSS-CRY-003`, `TSS-DB-003`), container non-root (`TSS-INF-001`), no credentials logged (`TSS-LOG-001`).
   - **Dependencies**: Lockfiles checked for high/critical CVEs (`TSS-DEP-001`, `TSS-DEP-002`).
4. **Deliver a Structured Decision**:
   - Group findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
   - Block release recommendation if any `CRITICAL` or `HIGH` issue or unredacted secret is present.
   - Provide exact `file:line`, CWE reference, and ready-to-apply fix guidance for every finding.
