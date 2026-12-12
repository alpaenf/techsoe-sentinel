# TechSoe Sentinel — OpenAI Codex Remediation Format

> Generated for: OpenAI Codex (`techsoe-sentinel remediate --agent codex`)

## Codex Working Guidelines

- Batasi perubahan hanya pada file dan rentang baris yang tercantum pada daftar temuan TechSoe Sentinel.
- Gunakan mode operasi yang ditentukan (`suggest`, `assisted`, atau `autonomous`) secara ketat.
- Jangan menonaktifkan rule scanner atau menghapus pemeriksaan keamanan untuk membuat scan lolos.
- Sertakan regression test yang membuktikan input berbahaya ditolak/ditangani aman.
- Akhiri alur kerja dengan menjalankan test suite proyek dan `techsoe-sentinel verify`.
