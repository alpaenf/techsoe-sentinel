# AI Coding Agent Integration

> Status: Planned (v0.1.0 MVP)  
> Reference: [PRD.md](./PRD.md)

## Target Agents

- Universal (`agents/universal/`)
- OpenAI Codex (`agents/codex/`)
- Cursor (`agents/cursor/`)
- Claude Code (`agents/claude-code/`)
- Google Antigravity (`agents/antigravity/`)

## Principles

- TechSoe Sentinel tetap berfungsi penuh secara lokal tanpa AI.
- Tidak ada source code yang dikirim ke server eksternal secara default.
- Hasil perbaikan dari AI wajib melalui tahap verifikasi (`techsoe-sentinel verify`).
