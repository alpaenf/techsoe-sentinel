# Contributing to TechSoe Sentinel

Terima kasih atas minat Anda berkontribusi pada **TechSoe Sentinel**.

## Ways to Contribute

- Melaporkan bug atau false positive/negative.
- Menambahkan atau menyempurnakan security rules (`rules/`) lengkap dengan referensi standar (OWASP/CWE/NIST) dan test fixtures.
- Meningkatkan scanner adapters, AI remediation templates, atau dokumentasi.

## Development Workflow

1. Fork repository dan buat branch baru dari `main`.
2. Pastikan setiap perubahan kode inti dilengkapi unit/integration tests (`cargo test`).
3. Jalankan formatting dan linting (`cargo fmt`, `cargo clippy`).
4. Buat Pull Request dengan deskripsi yang jelas menggunakan template yang tersedia.

## Security Rules Standards

- Semua rule wajib menggunakan prefix ID `TSS-`.
- Setiap rule wajib menyertakan referensi versi standar yang spesifik.
- Rule tanpa detection logic tidak boleh diklaim sebagai automated detection rule.
