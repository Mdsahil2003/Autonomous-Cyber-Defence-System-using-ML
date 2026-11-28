# Network, authentication and web telemetry

2026-11-28. **67% verified (4/6 release gates).** Five families now produce incidents from versioned observations. Model acceptance and deployment remain blocked on prior prerequisites.

| Source | Fixture incidents | Evidence |
| --- | --- | --- |
| Network | DoS and reconnaissance | Packet total and distinct destination ports in a fixed five-minute UTC bucket |
| Authentication | Repeated failures and suspicious sign-in | Five failures or a risk-flagged successful sign-in |
| Web | Suspicious web activity | Blocked observation with upstream flag |

The new runtime adds source-scoped ingest, canonical UTC event IDs and timestamps, SQLite observations, correlating rules, append-only review, and file replay. A compatible network observation may include all 41 raw features for the active classifier. Frozen model binaries and source verification files remain intact.

```powershell
$env:PYTHONUTF8 = '1'
$python = '.\.soc-venv\Scripts\python.exe'
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
& $python -m pip check
& $python -B src/soc_runtime.py --db '<disposable.db>' replay data/telemetry_network_auth_web.jsonl
& $python -B src/soc_runtime.py --db '<disposable.db>' replay data/telemetry_network_auth_web.jsonl
```

Twelve API/SQLite tests, one live MCP test and one dependency check passed. Replay accepted ten observations, produced five incidents, and marked all ten as duplicates on the second run. Independent QA reproduced a network 503 caused by a SQLite column ambiguity during JSON port expansion. Qualifying the column fixed it, and the affected tests and replay passed. QA also exercised out-of-order windows, restart, source scope, freshness, review attribution, and unavailable classification.

The Chrome Coverage workflow is tracked with the next phase, as are expanded fixture families. No configured live adapter or representative dataset was available. The [telemetry contract](../../docs/TELEMETRY.md) documents the additive database tables and rollback entry point.