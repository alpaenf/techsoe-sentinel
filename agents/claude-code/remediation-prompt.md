# TechSoe Sentinel — Claude Code Remediation Format

> Generated for: Claude Code (`techsoe-sentinel remediate --agent claude-code`)

## Claude Code Security Workflow

- Inspeksi lokasi temuan yang dilaporkan sebelum mengusulkan atau menerapkan perubahan.
- Terapkan prinsip least-change: perbaiki akar penyebab kerentanan tanpa refactor yang tidak relevan.
- Pastikan tidak ada secret mentah yang tertulis di kode, log, atau test fixture.
- Jalankan regression test proyek dan verifikasi ulang menggunakan `techsoe-sentinel verify`.
- Jangan menyatakan kerentanan `VERIFIED` sebelum verifikasi scanner selesai.
