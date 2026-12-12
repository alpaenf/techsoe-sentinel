# TechSoe Sentinel — Cursor Remediation Format

> Generated for: Cursor (`techsoe-sentinel remediate --agent cursor`)

## Cursor Agent Instructions

- Buka hanya file yang direferensikan (`@path/to/file`) pada setiap temuan keamanan.
- Usulkan diff yang kecil, mudah direview, dan tidak merusak perilaku bisnis yang ada.
- Ikuti strategi remediasi spesifik per rule `TSS-*` (misalnya parameterized query, context-aware output encoding, secret externalization).
- Tambahkan regression test sebelum menganggap perbaikan selesai.
- Verifikasi ulang hasil perbaikan dengan `techsoe-sentinel verify`.
