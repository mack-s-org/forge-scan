# Forge-Scan Agent Guardrails (Codex CLI / Native Agents)

Use the local `forge-scan` CLI directly (100% offline, zero background daemons):

1. After editing any source, SQL, env, or Docker file, run:
   ```bash
   forge-scan scan . --diff --strict
   ```
2. Before finalizing changes touching payments, ledger/stock mutations, webhooks, or AI tools, run targeted boundary and barrier-race verification:
   ```bash
   forge-scan fuzz . --strict
   ```
3. To generate a starter Forge airlock specification (`forge.yaml`) and run `forge-sysverify` if a `system.graph` is present:
   ```bash
   forge-scan init .
   ```
4. Fix all `CONFIRMED_RACE`, `CONFIRMED_IDEMPOTENCY_DUPLICATE`, `CONFIRMED_PANIC`, `CONFIRMED_SINK_ACCEPTED_BOUNDARY`, and Critical/High scanner findings before committing.
