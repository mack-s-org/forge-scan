---
name: forge-scan
description: Run zero-overhead offline sink-first security scanning (`forge-scan scan`) and targeted boundary/race verification (`forge-scan fuzz`) across Python, TypeScript/JavaScript, Rust, Go, and SQL codebases.
---

# Forge-Scan Native CLI Skill (Zero-Daemon / Zero-MCP)

Use the local `forge-scan` binary directly via shell — zero background servers, zero context-window bloat, 100% offline.

## Commands
- **Post-edit fast gate (`<50 ms`):** `forge-scan scan . --diff --strict`
- **Full codebase sink & coverage audit:** `forge-scan scan . --json`
- **Targeted Shaq & Kobe local fuzzing (boundaries + parallel barrier races):** `forge-scan fuzz . --strict`
- **Generate starter Forge airlock spec (`forge.yaml`) + verify graph:** `forge-scan init .`

## Engineering Rules
1. Never bypass or silence Critical/High findings (`RAW_SQL_INTERPOLATION`, `COMMAND_INJECTION`, `SUPABASE_MISSING_RLS`, `TOCTOU_RACE`, `AUTH_IDOR_WAYPOINT`, `AI_PROMPT_TO_TOOL_TAINT`, `SINK_BYPASS_PAYMENT`).
2. Whenever `forge-scan scan` flags `TOCTOU_RACE`, `WEBHOOK_MISSING_IDEMPOTENCY`, `FLOAT_MONEY_DOSAGE`, or `AI_TOOL_UNCLAMPED_ARG`, run `forge-scan fuzz .` to test for concrete `CONFIRMED_RACE`, `CONFIRMED_IDEMPOTENCY_DUPLICATE`, `CONFIRMED_PANIC`, or boundary failures.
3. Isolate `STRIPE_SECRET_KEY`, `TWILIO_AUTH_TOKEN`, `SUPABASE_SERVICE_ROLE_KEY`, and `/dev/tty*` inside `forge-relay` instead of web routes or AI agents.
4. Use integer minor units (cents/u64) or `Decimal` for money and integer micrograms/microliters for dosages.
