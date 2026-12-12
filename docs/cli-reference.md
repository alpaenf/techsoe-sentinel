# CLI Reference

> Status: Planned Specification (v0.1.0 MVP)  
> Reference: [PRD.md](./PRD.md)

## Planned Commands

| Command | Description |
|---|---|
| `techsoe-sentinel init` | Membuat konfigurasi awal pada project |
| `techsoe-sentinel scan .` | Memindai source code pada direktori target |
| `techsoe-sentinel scan . --language php` | Memindai khusus bahasa tertentu |
| `techsoe-sentinel explain <RULE_ID>` | Menjelaskan kerentanan berdasarkan Rule ID (contoh: `TSS-DB-001`) |
| `techsoe-sentinel remediate --agent <AGENT>` | Menghasilkan instruksi perbaikan untuk AI coding agent |
| `techsoe-sentinel verify` | Memindai ulang dan memverifikasi hasil perbaikan |
| `techsoe-sentinel report --format json` | Menghasilkan laporan keamanan terstruktur |
| `techsoe-sentinel rules list` | Menampilkan daftar security rules |
| `techsoe-sentinel rules update` | Memperbarui ruleset |
| `techsoe-sentinel --version` | Menampilkan versi TechSoe Sentinel |
