# MITRE CWE Mapping — TechSoe Sentinel

- **Official URL:** https://cwe.mitre.org/

Daftar klasifikasi CWE yang dipetakan oleh ruleset `v0.1.0` (30 rules):

| CWE | Weakness | Rule ID |
|---|---|---|
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory (Path Traversal) | `TSS-INP-001` |
| CWE-78 | OS Command Injection | `TSS-CMD-001` |
| CWE-79 | Cross-Site Scripting (XSS) | `TSS-XSS-001` |
| CWE-89 | SQL Injection | `TSS-DB-001` |
| CWE-95 | Eval Injection / Dynamic Code Execution | `TSS-INP-003` |
| CWE-200 | Exposure of Sensitive Information | `TSS-API-004` |
| CWE-250 | Execution with Unnecessary Privileges | `TSS-INF-001` |
| CWE-256 | Plaintext Storage of a Password | `TSS-AUTH-002` |
| CWE-295 | Improper Certificate Validation | `TSS-CRY-003` |
| CWE-319 | Cleartext Transmission of Sensitive Information | `TSS-DB-003` |
| CWE-321 | Use of Hard-coded Cryptographic Key | `TSS-SEC-002` |
| CWE-328 | Use of Weak Hash | `TSS-CRY-001` |
| CWE-338 | Use of Cryptographically Weak PRNG | `TSS-CRY-002` |
| CWE-347 | Improper Verification of Cryptographic Signature | `TSS-AUTH-001` |
| CWE-352 | Cross-Site Request Forgery (CSRF) | `TSS-API-003` |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | `TSS-INP-006` |
| CWE-489 | Active Debug Code | `TSS-CFG-001` |
| CWE-502 | Deserialization of Untrusted Data | `TSS-INP-002` |
| CWE-532 | Insertion of Sensitive Information into Log File | `TSS-LOG-001` |
| CWE-601 | URL Redirection to Untrusted Site (Open Redirect) | `TSS-AUTHZ-003` |
| CWE-611 | Improper Restriction of XML External Entity Reference (XXE) | `TSS-INP-004` |
| CWE-614 | Sensitive Cookie in HTTPS Session Without 'Secure' Attribute | `TSS-AUTH-003` |
| CWE-639 | Authorization Bypass Through User-Controlled Key (IDOR) | `TSS-AUTHZ-001` |
| CWE-798 | Use of Hard-coded Credentials | `TSS-SEC-001`, `TSS-AUTH-004` |
| CWE-915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes | `TSS-AUTHZ-002` |
| CWE-918 | Server-Side Request Forgery (SSRF) | `TSS-API-002` |
| CWE-942 | Permissive Cross-domain Policy with Untrusted Domains (CORS) | `TSS-API-001` |
| CWE-943 | Improper Neutralization of Special Elements in Data Query Logic (NoSQLi) | `TSS-DB-002` |
| CWE-1336 | Improper Neutralization of Special Elements Used in a Template Engine (SSTI) | `TSS-INP-005` |
