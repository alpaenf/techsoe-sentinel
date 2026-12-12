# Detection Evaluation & Benchmark Methodology

> Version: `0.1.0`  
> Reference: [PRD.md](./PRD.md) (Section 3.2 Success Metrics)

## Purpose

Dokumen ini menjelaskan metodologi evaluasi deteksi kerentanan TechSoe Sentinel untuk mengukur akurasi ruleset (`true positive`, `false positive`, `false negative`) secara terukur dan transparan.

> **Important Notice:** Automated static analysis dan secret scanning tidak menjamin seluruh kerentanan pada sebuah aplikasi dapat ditemukan. Hasil evaluasi ini merupakan baseline kualitas pengembangan MVP.

## Fixture Suites

| Fixture Directory | Purpose | Languages Covered |
|---|---|---|
| `tests/fixtures/sample-app/` | Clean baseline fixture (zero expected high/critical findings) | PHP, JavaScript, TypeScript, Python |
| `tests/fixtures/vulnerable-app/` | Intentionally vulnerable fixtures (`TSS-DB-001`, `TSS-XSS-001`, `TSS-CMD-001`, `TSS-CRY-001`, `TSS-API-001`, `TSS-CFG-001`) | PHP, TypeScript, Python |
| `tests/integration/scanner_tests.rs` | Deterministic Semgrep & Gitleaks JSON parser, normalization, redaction, and enrichment tests | All MVP languages |
| `tests/regression/verification_tests.rs` | End-to-end remediation lifecycle (`PARTIALLY_VERIFIED` → `VERIFIED`, regression failure → `VERIFICATION_FAILED`) | Cross-language |

## Automated Evaluation Checks (CI)

Setiap commit dan Pull Request menjalankan verifikasi berikut melalui `.github/workflows/ci.yml`:

1. **Schema & Integrity Check:** `techsoe-sentinel rules validate` memastikan seluruh 30 rules `TSS-*` valid, unik, dan merujuk standar internasional.
2. **Detection Logic Coverage Check:** Integration test `every_automated_rule_points_to_an_existing_integration_file` memastikan tidak ada rule automated tanpa file deteksi nyata di `integrations/`.
3. **False-PASS Prevention Check:** Test memastikan scanner yang gagal/tidak tersedia selalu menghasilkan `INCOMPLETE` / `VERIFICATION_FAILED`.
4. **Secret Redaction Check:** Test memastikan kredensial mentah tidak pernah muncul pada output JSON maupun Terminal.

## Running Local Evaluation with External Scanners

Jika `semgrep` dan `gitleaks` terpasang secara lokal:

```bash
# Scan clean fixture (expect zero findings, outcome CLEAN)
techsoe-sentinel scan tests/fixtures/sample-app --format json

# Scan intentionally vulnerable fixture (expect findings across PHP/TS/Python)
techsoe-sentinel scan tests/fixtures/vulnerable-app --format terminal
```
