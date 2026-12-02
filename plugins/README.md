# `forge-scan` Zero-Overhead CLI Plugins & Native Agent Hooks

100% offline, local-first polyglot sink-first scanner (`forge-scan scan`) + targeted boundary/race fuzzer (`forge-scan fuzz`).
Zero background daemons. Zero MCP context-window bloat.

## 1. Install Locally (Prebuilt Binary or Build From Source)
```sh
# Prebuilt binary (SHA-256 + GitHub SLSA build provenance attested)
curl -fsSL https://github.com/mack-s-org/forge-scan/releases/latest/download/install.sh | sh

# Or audit & compile directly from public source
cargo install --git https://github.com/mack-s-org/forge-scan
```

## 2. One-Line Native Agent Setup

### Claude Code (Native Plugin: `plugin.json` + `SKILL.md` + `PostToolUse` `<50 ms` Diff Gate)
```sh
claude --plugin-dir ~/.local/share/forge-scan/plugins/claude-code
```
Or copy into any repo directly:
```sh
mkdir -p .claude/skills/forge-scan && cp ~/.local/share/forge-scan/plugins/claude-code/hooks/hooks.json .claude/settings.local.json && cp ~/.local/share/forge-scan/plugins/claude-code/skills/forge-scan/SKILL.md .claude/skills/forge-scan/SKILL.md
```

### Cursor (Auto-Applied `.cursor/rules/forge.mdc`)
```sh
mkdir -p .cursor/rules && cp ~/.local/share/forge-scan/plugins/cursor/.cursor/rules/forge.mdc .cursor/rules/forge.mdc
```

### Codex CLI (`AGENTS.md` + `SKILL.md`)
```sh
cp ~/.local/share/forge-scan/plugins/codex/AGENTS.md ./AGENTS.forge-scan.md && mkdir -p .agents/skills/forge-scan && cp ~/.local/share/forge-scan/plugins/codex/SKILL.md .agents/skills/forge-scan/SKILL.md
```

### Git `pre-commit` Hook (`<50 ms` Local Gate)
```sh
cp ~/.local/share/forge-scan/plugins/hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

## CLI Subcommands
- `forge-scan scan <dir> [--json] [--strict] [--diff]` — Polyglot sink-first scan, stack fingerprint, Verified Sink Coverage %, and AI blast radius.
- `forge-scan fuzz <dir> [--json] [--strict] [--workers N] [--timeout-ms N] [--url http://127.0.0.1:<port>/...]` — Targeted Shaq & Kobe local verification: boundary/edge values (`-1`, `0`, `NaN`, `2^64`, inverted bounds `min > max`, null/empty) + barrier-synchronized parallel race attacks on flagged `TOCTOU` and missing-idempotency handlers.
- `forge-scan init <dir> [--out forge.yaml] [--dry-run] [--llm]` — Generates starter `forge.yaml` from discovered sinks and runs `forge-sysverify` if a `system.graph` exists.
