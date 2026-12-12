# OWASP Standards Mapping — TechSoe Sentinel

## OWASP ASVS (Application Security Verification Standard)

- **Referenced Version:** `5.0.0`
- **Official URL:** https://owasp.org/www-project-application-security-verification-standard/

TechSoe Sentinel memetakan setiap security rule (`TSS-*`) ke persyaratan verifikasi OWASP ASVS untuk membantu developer menerapkan kontrol keamanan yang konsisten.

## OWASP Top 10

- **Referenced Version:** `2021`
- **Official URL:** https://owasp.org/Top10/

| OWASP Top 10 (2021) | Mapped TechSoe Sentinel Rules |
|---|---|
| `A01:2021` Broken Access Control | `TSS-AUTHZ-001`, `TSS-AUTHZ-002`, `TSS-AUTHZ-003`, `TSS-INP-001` |
| `A02:2021` Cryptographic Failures | `TSS-CRY-001`, `TSS-CRY-002`, `TSS-CRY-003`, `TSS-DB-003`, `TSS-AUTH-002`, `TSS-SEC-002` |
| `A03:2021` Injection | `TSS-DB-001`, `TSS-DB-002`, `TSS-XSS-001`, `TSS-CMD-001`, `TSS-INP-003`, `TSS-INP-005` |
| `A04:2021` Insecure Design | `TSS-INP-006`, `TSS-API-003` |
| `A05:2021` Security Misconfiguration | `TSS-API-001`, `TSS-API-004`, `TSS-CFG-001`, `TSS-INP-004`, `TSS-INF-001` |
| `A07:2021` Identification & Authentication Failures | `TSS-AUTH-001`, `TSS-AUTH-003`, `TSS-AUTH-004`, `TSS-SEC-001` |
| `A08:2021` Software & Data Integrity Failures | `TSS-INP-002` |
| `A09:2021` Security Logging & Monitoring Failures | `TSS-LOG-001` |
| `A10:2021` Server-Side Request Forgery (SSRF) | `TSS-API-002` |

> **Disclaimer:** Automated scanning tidak merupakan sertifikasi atau jaminan kepatuhan penuh terhadap OWASP ASVS/Top 10.
