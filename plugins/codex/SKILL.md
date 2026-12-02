---
name: forge-scan
description: Offline polyglot sink-first scanner and targeted local boundary/race fuzzer via native CLI.
---

# Forge-Scan Skill (Codex CLI)

Run `forge-scan` directly from the shell (zero background server):
- Fast diff check (`<50 ms`): `forge-scan scan . --diff --strict`
- Full repo audit: `forge-scan scan . --json`
- Targeted sink boundary & concurrent barrier race verification: `forge-scan fuzz . --strict`
- Starter `forge.yaml` + graph check: `forge-scan init .`

Never ignore `CONFIRMED_RACE`, `CONFIRMED_IDEMPOTENCY_DUPLICATE`, `CONFIRMED_PANIC`, or Critical static findings.
