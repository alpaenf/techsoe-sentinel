# Security Rules Specification

> Status: Planned Specification (v0.1.0 MVP)  
> Reference: [PRD.md](./PRD.md)

Security rules didefinisikan dalam format YAML di direktori `rules/` dengan prefix ID `TSS-` (contoh: `TSS-DB-001`).

## Required Fields

- `id` — Unique identifier dengan prefix `TSS-`
- `title` — Judul aturan keamanan
- `category` — Kategori keamanan
- `severity` — `critical | high | medium | low | informational`
- `confidence` — Tingkat keyakinan deteksi
- `languages` — Bahasa pemrograman yang didukung
- `standards` — Referensi versi standar (OWASP ASVS, OWASP Top 10, CWE, NIST SSDF)
- `description` — Penjelasan kerentanan
- `detection` — Konfigurasi engine dan file deteksi
- `remediation` — Strategi dan instruksi perbaikan
- `verification` — Persyaratan verifikasi dan regression test
