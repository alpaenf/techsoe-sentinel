# Security Rules Specification

> Ruleset Version: `0.1.0` (`30` validated rules)  
> Reference: [PRD.md](./PRD.md)

Seluruh security rules didefinisikan dalam format YAML di direktori `rules/` dengan prefix ID wajib `TSS-<AREA>-<NNN>` (contoh: `TSS-DB-001`).

## Schema Example

```yaml
id: TSS-DB-001
title: SQL Injection Prevention
category: database-security
severity: critical
confidence: high
languages:
  - php
  - javascript
  - typescript
  - python
standards:
  owasp_asvs: "5.0.0"
  owasp_top10: "2021-A03"
  cwe: "CWE-89"
  nist_ssdf: "PW.8"
description: >
  Detect potentially unsafe SQL queries involving untrusted user input.
detection:
  engine: semgrep
  rule_file: integrations/semgrep/sql-injection.yaml
  automated: true
remediation:
  strategy: parameterized-query
  instruction: >
    Replace unsafe SQL interpolation with parameterized queries.
verification:
  required: true
  regression_test: true
  checklist:
    - Confirm all dynamic query values use parameter binding.
```

## Validation Rules Enforced Automatically

Jalankan `techsoe-sentinel rules validate` untuk memverifikasi seluruh rule terhadap aturan ketat berikut:

1. `id` wajib berformat `TSS-<AREA>-<NNN>` dan unik di seluruh ruleset.
2. `title`, `description`, `languages`, `remediation.strategy`, dan `remediation.instruction` tidak boleh kosong.
3. `standards` wajib menyertakan minimal satu referensi versi standar yang spesifik (`owasp_asvs`, `owasp_top10`, `cwe`, atau `nist_ssdf`).
4. Rule dengan `detection.automated: true` wajib menyertakan `detection.rule_file` atau `detection.pattern` dan tidak boleh menggunakan `engine: manual`.
5. Setiap file yang dirujuk oleh `detection.rule_file` diverifikasi keberadaannya oleh test integrasi CI (`every_automated_rule_points_to_an_existing_integration_file`).
