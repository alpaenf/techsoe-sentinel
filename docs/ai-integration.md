# AI Coding Agent Integration

> Status: Phase 3 Active (`v0.1.0`)  
> Reference: [PRD.md](./PRD.md)

## Supported AI Coding Agents

| Agent | CLI Flag | Template |
|---|---|---|
| Universal | `--agent universal` | `agents/universal/remediation-guide.md` |
| OpenAI Codex | `--agent codex` | `agents/codex/remediation-prompt.md` |
| Cursor | `--agent cursor` | `agents/cursor/remediation-rule.md` |
| Claude Code | `--agent claude-code` | `agents/claude-code/remediation-prompt.md` |
| Google Antigravity | `--agent antigravity` | `agents/antigravity/remediation-workflow.md` |

## Usage Examples

```bash
# Generate Codex remediation instructions from latest scan report
techsoe-sentinel remediate --agent codex

# Focus on High/Critical findings in Assisted mode and save to Markdown
techsoe-sentinel remediate --agent cursor --mode assisted --severity high -o remediation-cursor.md

# Export machine-readable JSON plan for a single rule
techsoe-sentinel remediate --agent antigravity --rule TSS-DB-001 --json
```

## Remediation Modes

- `suggest` (default): Rekomendasi perbaikan tanpa mengubah source code.
- `assisted`: Menghasilkan instruksi diff minimal yang memerlukan persetujuan developer.
- `autonomous`: Membatasi ruang lingkup pada perubahan terisolasi di version control dengan verifikasi wajib.

## Privacy & Verification Principles

- Seluruh instruksi remediasi dihasilkan secara **100% lokal** tanpa mengirim source code ke layanan AI eksternal.
- AI coding agent bukan sumber kebenaran tunggal — hasil perbaikan wajib diverifikasi melalui `techsoe-sentinel verify`.
