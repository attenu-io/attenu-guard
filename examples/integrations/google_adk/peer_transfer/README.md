# ADK peer transfer, contained

*An [ADK](https://google.github.io/adk-docs/) recipe: three `LlmAgent`s, one plugin. Runs offline with a scripted
model — no API key. Verified against **google-adk 2.7.1 and 2.17.1** on 2026-12-28.*

## What ADK does

ADK has a flag for *who may transfer*: `disallow_transfer_to_peers`. Issue
[#3850](https://github.com/google/adk-python/issues/3850) reported that it was not enforced. The fix
[`fa18d26a`](https://github.com/google/adk-python/commit/fa18d26a) covered the `flows/llm_flows` path in 2.7.1. On
the workflow path that 2.x runs by default, google-adk 2.7.1 and 2.8.0 still let a flagged peer transfer through.
From 2.9.0 that path refuses it too: `Cannot transfer from 'analyst' to peer agent 'exporter':
disallow_transfer_to_peers is set.` That is real enforcement, and the right place for it.

## What this recipe shows

1. **The flag, on your release.** The demo runs a flagged peer transfer with no guard and prints what the
   installed google-adk does. The test next to this file pins the answer per release.
2. **A transfer ADK permits passes authority whole.** The flag decides *who* may transfer; nothing narrows
   *what the receiving agent may do*. With no flag set, the analyst hands off to `exporter` and the exporter's
   export tool *body runs*.
3. **With the plugin, the receiving agent holds only what the sender holds.** `DelegationGuardPlugin` gives each
   agent `meet(parent, requested)` — the exporter reached via the analyst holds only what the analyst holds — so
   the export is denied **before the tool body runs**. The sink the tool writes into is empty; in the unguarded
   run it is not.
4. **The record verifies offline.** The hash-chained audit log verifies with no service; a signed evidence bundle
   verifies integrity, child ⊆ parent and containment from the bundle alone.

```bash
pip install 'attenu-guard[google-adk]'
python examples/integrations/google_adk/peer_transfer/demo.py
# RUN_LIVE=1 GOOGLE_API_KEY=... python examples/integrations/google_adk/peer_transfer/live_smoke.py
```

Expected: `[1]` what your google-adk does with the flag · `[2]` the permitted transfer goes through and the export
body runs · `[3]` the transfer still goes through, the export is `authority_denied`, side effects `[]`,
`exporter ⊆ analyst ⊆ root` · `[4]` chain and bundle verify · `RESULT: OK`.

## Trust boundary (read this before relying on it)

The plugin mediates ADK's tool dispatch (`before_tool_callback`) and agent transfers. It does **not** see a direct
Python call around ADK (`crm_export("…")` from your own code runs — the test proves it), other processes, or the
credentials the process itself holds. Inside that boundary: a denied call never executes its body; an undeclared
tool is denied by default; retries stay denied and each attempt is on the ledger; if the audit log cannot be written
the call does not proceed; a missing plugin makes `require_guard` refuse to run the app.

## Evidence manifest

| Claim | Pinned to | Test |
|---|---|---|
| A flagged peer transfer goes through on 2.7.1 and 2.8.0 and is refused from 2.9.0 | run on 2.7.1, 2.8.0, 2.9.0, 2.9.1, 2.10.0, 2.11.0, 2.12.0 and 2.17.1 on 2026-12-28 | `test_semantic_flag_enforcement_matches_the_recorded_version` |
| A transfer ADK permits runs the peer's export body | this recipe, no flag set | `test_semantic_a_permitted_peer_transfer_runs_the_peers_tool` |
| Export denied before the body runs (side-effect oracle) | this recipe | `test_side_effect_oracle_denied_export_left_no_trace` |
| exporter ⊆ analyst ⊆ root | `Guard.is_narrower_than` | `test_authority_is_monotonic_down_the_chain` |
| Undeclared tool denied by default · retries stay denied · guard absent refuses to run · audit-write failure fails closed · direct call is outside the boundary · tampered bundle fails | this recipe | `test_bypass_*` |

Related: OWASP Top 10 for Agentic Applications 2026 — ASI03 (un-scoped privilege inheritance), ASI07, ASI08 ·
Agent Baseline AUT-03 (delegation attenuation) · [`docs/DENIAL-CONTRACT.md`](../../../../docs/DENIAL-CONTRACT.md).

## What remains ADK's

Transfer routing, the flag and its enforcement, and the plugin hooks this recipe stands on.
