# `forge-scan`

Open-source (`Apache-2.0`), 100% local-first polyglot sink-first codebase scanner, live barrier-synchronized race/boundary fuzzer, and zero-overhead native agent hooks (Claude Code, Cursor, Codex, `pre-commit`).

- **Zero network calls during scanning** (all parsing is local via Rust + `tree-sitter`).
- **Zero background daemons or MCP bloat** (pure CLI + native hooks).
- **Fully auditable Rust source** with GitHub SLSA Build Provenance Attestations on every release binary.

## Install

### Option 1 — Build directly from source (recommended for auditors)

```sh
cargo install --locked --git https://github.com/mack-s-org/forge-scan
```

### Option 2 — Prebuilt binary (SHA-256 + GitHub SLSA Provenance)

```sh
curl -fsSL https://github.com/mack-s-org/forge-scan/releases/latest/download/install.sh | sh && ~/.local/bin/forge-scan scan .
```

Verify the installed binary's cryptographic Sigstore/SLSA provenance directly against this repository's public GitHub Actions build:

```sh
gh attestation verify ~/.local/bin/forge-scan -R mack-s-org/forge-scan
```

## Usage

```sh
# Polyglot sink-first scan (Python, TypeScript/JS, Rust, Go, SQL, Docker/.env)
forge-scan scan .
forge-scan scan . --diff --strict
forge-scan scan . --json

# Real-execution boundary & 20-worker barrier race fuzzing (loopback only)
forge-scan fuzz . --workers 20 --url http://127.0.0.1:8000/withdraw

# Stateful conformance fuzzing against a forge.yaml spec
forge-scan fuzz . --spec forge.yaml --url http://127.0.0.1:8000 --steps 20 --workers 20

# Draft a starter forge.yaml from discovered critical sinks
forge-scan init .
```

## Native Agent Hooks

```sh
# Claude Code (native plugin + SKILL.md + PostToolUse diff gate)
claude --plugin-dir ~/.local/share/forge-scan/plugins/claude-code

# Cursor (auto-applied .cursor/rules/forge.mdc)
mkdir -p .cursor/rules && cp ~/.local/share/forge-scan/plugins/cursor/.cursor/rules/forge.mdc .cursor/rules/forge.mdc

# Codex CLI
cp ~/.local/share/forge-scan/plugins/codex/AGENTS.md ./AGENTS.forge-scan.md && mkdir -p .agents/skills/forge-scan && cp ~/.local/share/forge-scan/plugins/codex/SKILL.md .agents/skills/forge-scan/SKILL.md

# Git pre-commit hook
cp ~/.local/share/forge-scan/plugins/hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

## Codebase Layout

- [src/ast_extract.rs](src/ast_extract.rs) — `tree-sitter` polyglot call-site, guard, and AI/MCP tool extraction (Python, TS/JS, Rust, Go).
- [src/sql_config.rs](src/sql_config.rs) — SQL schema, `.env*`, and `Dockerfile`/`docker-compose` auditing.
- [src/graph.rs](src/graph.rs) — Deterministic sink-first reverse call graph and blast-radius tracing.
- [src/fuzz.rs](src/fuzz.rs) — Isolated real-execution boundary (`-1`, `0`, `NaN`, `2^64`) and barrier-synchronized race fuzzer (strictly refuses non-loopback targets).
- [sinks.toml](sinks.toml) — Declarative sink packs (`Commerce/Ledger`, `AI/MCP Agent`, `Web/Auth/Supabase`, `Cyber-Physical/Hardware`).
- [plugins/](plugins/) — Native Claude Code, Cursor, Codex, and `pre-commit` configurations.
- [dist/install.sh](dist/install.sh) — POSIX `sh` installer (`set -eu`, SHA-256 verification before extraction).

## Uninstall

```sh
rm -rf ~/.local/bin/forge-scan ~/.local/share/forge-scan
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
