# `forge-scan`

Open-source (`Apache-2.0`), 100% local-first polyglot sink-first codebase scanner, white-box boundary/race fuzzer, local `<5 ms` blueprint checker (`check`), 15-trap skeptic red-team harness (`verify-verifier`), and zero-overhead native agent hooks (Claude Code, Cursor, Codex, `pre-commit`).

- **Zero network calls during scanning or verification** (all parsing is local via Rust + `tree-sitter`).
- **Zero background daemons or MCP bloat** (pure CLI + native hooks).
- **Fully auditable Rust source** with GitHub SLSA v1 Build Provenance Attestations on every release binary.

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
# 1. Polyglot sink-first scan (Python, TypeScript/JS, Rust, Go, SQL, node:http, S3, raw AI HTTP)
forge-scan scan .
forge-scan scan . --diff --strict
forge-scan scan . --json
forge-scan scan . --sarif-out forge-scan.sarif
forge-scan scan . --write-baseline .forge-baseline.json
forge-scan scan . --baseline .forge-baseline.json --strict

# 2. White-box boundary, schema-aware & 20-worker barrier race fuzzing (loopback only)
forge-scan fuzz . --workers 20 --url http://127.0.0.1:8000/withdraw

# 3. Stateful conformance fuzzing against forge.yaml with delta-debugging curl reproducers
forge-scan fuzz . --spec forge.yaml --url http://127.0.0.1:8000 --steps 20 --workers 20

# 4. Draft starter forge.yaml rules & run <5 ms local structural check + 3-step counterexample trace
forge-scan init .
forge-scan check forge.yaml

# 5. Red-team the verifier live with 15 adversarial sabotage traps + 1,968-byte ARM64 receipt & RFC 6962 Merkle check
forge-scan verify-verifier
forge-scan verify-verifier --custom-trap ./broken-forge.yaml
forge-scan verify-verifier --bundle ./dist/my_service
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

- [src/ast_extract.rs](src/ast_extract.rs) — `tree-sitter` polyglot call-site, `args[0]` SQLi, raw `node:http`/`Bun`/`Deno` entrypoints, Postgres/S3/AI HTTP sinks, and AI/MCP + raw LLM tool-dispatch extraction.
- [src/ai_ssrf.rs](src/ai_ssrf.rs) — OWASP LLM02 model-output-to-sink taint (`LLM_OUTPUT_TO_SINK`), unvalidated structured LLM output (`LLM_UNVALIDATED_STRUCTURED_OUTPUT`), and server-side SSRF (`SSRF_UNVALIDATED_URL`).
- [src/reliability.rs](src/reliability.rs) — Static production-reliability checks (`ASYNC_CHECK_AWAIT_WRITE_RACE` with sibling-lock consistency amplification, `ON_CONFLICT_BLIND_DUPLICATE`, `LLM_UNBOUNDED_PROMPT_PAYLOAD`, `HTTP_SERVER_MISSING_TIMEOUTS`, `DB_POOL_MISSING_TIMEOUTS`, and `VERIFY_ERROR_UNMAPPED_500`).
- [src/sql_config.rs](src/sql_config.rs) — SQL schema, `.env*`, and `Dockerfile`/`docker-compose` auditing.
- [src/graph.rs](src/graph.rs) — Deterministic sink-first reverse call graph, outermost hop collapsing, loopback-only listener awareness, and cross-file entrypoint reachability.
- [src/reporting.rs](src/reporting.rs) — OASIS SARIF 2.1.0 export, line-shift-stable baseline diffing (`--baseline` / `--write-baseline`), and auditable inline `forge-ignore` suppressions.
- [src/whitebox.rs](src/whitebox.rs) — `tree-sitter` branch constant (`C-1/C/C+1`) & literal extraction, Pydantic/Zod/TS interface schemas, and loopback OpenAPI discovery.
- [src/fuzz.rs](src/fuzz.rs) — Isolated real-execution boundary, FastAPI `TestClient`, barrier race fuzzer, and delta-debugging `curl` reproducer shrinker.
- [src/blueprint.rs](src/blueprint.rs) — `<5 ms` big-int Kirchhoff conservation, Tarjan SCC cycle check, bounded BFS 3-step counterexamples, and 15-trap `verify-verifier`.
- [src/init_spec.rs](src/init_spec.rs) — Real entrypoint-to-sink `forge.yaml` flow synthesis (semantic units, clamped AI tool params, isolated secrets, and full call-chain provenance).
- [src/sample_receipt.rs](src/sample_receipt.rs) — Byte-pinned 1,968-byte `clamp16` ARM64 machine-code image, FIPS 180-4 SHA-256, and RFC 6962 Merkle inclusion/consistency verification.
- [sinks.toml](sinks.toml) — Declarative sink packs (`Commerce/Ledger`, `AI/MCP Agent`, `Web/Auth/Supabase`, `Cyber-Physical/Hardware`).
- [plugins/](plugins/) — Native Claude Code, Cursor, Codex, and `pre-commit` configurations.
- [dist/install.sh](dist/install.sh) — POSIX `sh` installer (`set -eu`, SHA-256 verification before extraction).

## Uninstall

```sh
rm -rf ~/.local/bin/forge-scan ~/.local/share/forge-scan
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
