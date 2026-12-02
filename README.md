# `forge-scan`

100% local-first polyglot sink-first scanner, targeted boundary/race fuzzer, and zero-overhead native agent hooks (Claude Code, Cursor, Codex, `pre-commit`).

Zero background daemons. Zero network calls during scanning.

## Quick Install

```sh
curl -fsSL https://forge.sh/install.sh | sh && forge-scan scan .
```

Or install directly from GitHub Releases:

```sh
curl -fsSL https://github.com/mack-s-org/forge-scan/releases/latest/download/install.sh | sh
```

The installer detects `darwin-arm64`, `darwin-x86_64`, `linux-arm64`, or `linux-x86_64`, verifies the tarball against `SHA256SUMS` before extraction, and installs `forge-scan` to `~/.local/bin/forge-scan` plus native agent plugins to `~/.local/share/forge-scan/plugins`.

## Usage

```sh
# Fast polyglot sink scan (Python, TypeScript/JS, Rust, Go, SQL)
forge-scan scan .

# Live barrier-synchronized race & boundary fuzzing against a local server
forge-scan fuzz . --workers 20 --url http://127.0.0.1:8000/withdraw

# Draft starter forge.yaml rules for discovered critical sinks
forge-scan init .
```

## Native Agent Hooks (Zero MCP Overhead)

```sh
# Claude Code (plugin + SKILL.md + PostToolUse diff gate)
claude --plugin-dir ~/.local/share/forge-scan/plugins/claude-code

# Cursor (.cursor/rules/forge.mdc)
mkdir -p .cursor/rules && cp ~/.local/share/forge-scan/plugins/cursor/.cursor/rules/forge.mdc .cursor/rules/forge.mdc

# Codex CLI
cp ~/.local/share/forge-scan/plugins/codex/AGENTS.md ./AGENTS.forge-scan.md && mkdir -p .agents/skills/forge-scan && cp ~/.local/share/forge-scan/plugins/codex/SKILL.md .agents/skills/forge-scan/SKILL.md

# Git pre-commit hook
cp ~/.local/share/forge-scan/plugins/hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

---

**Scanner CLI:** Free binary distribution.
**Proof Engine:** By invitation at [https://forge.sh](https://forge.sh).
