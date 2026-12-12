# NIST SSDF Reference — TechSoe Sentinel

- **Referenced Framework:** NIST SP 800-218 (Secure Software Development Framework, v1.1)
- **Official URL:** https://csrc.nist.gov/Projects/ssdf

## Mapped Practices

- **PS.1** (Protect All Forms of Code from Unauthorized Access and Tampering) — Secret detection (`TSS-SEC-001`, `TSS-SEC-002`) dan perlindungan kredensial.
- **PW.7** (Review and/or Analyze Human-Readable Code) — Automated SAST melalui Semgrep adapter & rules engine.
- **PW.8** (Test Executable Code to Identify Vulnerabilities and Verify Compliance) — Verification Engine (`techsoe-sentinel verify`) & regression test recommendations.
- **PW.9** (Configure Software to Have Secure Settings by Default) — Configuration & infrastructure rules (`TSS-CFG-001`, `TSS-API-001`, `TSS-INF-001`, `TSS-AUTH-003`).
- **RV.2** (Assess, Prioritize, and Remediate Vulnerabilities) — Severity classification + AI Remediation Engine (`techsoe-sentinel remediate`).
