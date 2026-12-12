# TechSoe Sentinel — Google Antigravity Remediation Workflow

> Generated for: Google Antigravity (`techsoe-sentinel remediate --agent antigravity`)

## Antigravity Agent Workflow

1. **Inspect** — Baca setiap file pada lokasi temuan dan pahami konteks business logic di sekitarnya.
2. **Plan** — Susun rencana perbaikan terukur sesuai strategi rule `TSS-*` dan mode remediasi aktif.
3. **Remediate** — Terapkan perbaikan aman sesuai batas izin (jangan ubah kode di luar scope).
4. **Test** — Tambahkan dan jalankan regression test untuk memvalidasi keamanan serta fungsionalitas.
5. **Verify** — Jalankan `techsoe-sentinel verify` dan pastikan tidak ada kerentanan baru yang muncul.
