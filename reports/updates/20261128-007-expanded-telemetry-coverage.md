# Expanded telemetry and Coverage workspace

2026-11-28. **67% verified (4 of 6 release gates).** The four locally passed gates remain passed. Coverage and verification below describe engineering evidence from synthetic fixtures. Production model accuracy and staging acceptance remain separate.

## Delivered coverage

| Source | Fixture-verified families | Representative verification |
| --- | --- | --- |
| Network | Denial of service, reconnaissance | Pending compatible telemetry |
| Authentication | Suspicious sign-in, repeated failures | Pending identity-provider telemetry |
| Web | Suspicious web activity | Pending labeled WAF or application observations |
| Endpoint | Malware, ransomware, privilege change, lateral movement | Pending endpoint verdicts and visibility |
| Email | Phishing | Pending mail security labels |
| Egress | Unusual outbound transfers | Pending volume and approval data |
| Cloud audit | Cloud identity misuse, privilege change | Pending cloud activity and risk context |

The two replay files contain 27 synthetic observations and produce 13 fixture incidents. Replays are atomic, retries preserve counts, and fixture observations do not mark live sources connected. The coverage API exposes awaiting, connected, stale and fixture-only states. Incident filtering by detection and mode leads to an evidence dialog with the rule reason, source event IDs, fields, and an attributed review history.

The Coverage page is under `/soc/coverage` in the composed `src/soc_runtime.py` app. The original app remains available for classifier-only use. The [telemetry contract](../../docs/TELEMETRY.md) documents source token configuration, schema fields, replay, fixed UTC windows, and rollback. The [deployment runbook](../../docs/DEPLOYMENT_ACCEPTANCE.md) lists the runtime secret setting. The Docker build configuration and CI syntax check include the Coverage assets.

## Verification

```powershell
$python = '.\.soc-venv\Scripts\python.exe'
& $python -X utf8 -B -m unittest discover -s tests -v
& $python -X utf8 -B tests/smoke_mcp.py
& $python -X utf8 -B tests/model_evaluator_smoke.py
node --check static/coverage.js
node --check tests/browser_smoke.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
& $python -m pip check
& $python -m pip_audit --local --timeout 10 --progress-spinner off
Get-FileHash src/soc.py,models/soc_acceptance_v1/manifest.json
```

- Final API and SQLite suite passed **15/15**. Independent QA passed **9/9** telemetry tests, covering valid and benign observations, schema and scope rejection, threshold edges, out-of-order events, concurrent retry, restart, degraded sources, review attribution, and rollback. The expanded catalog initially broke a narrow test assertion that expected exactly five families. QA scoped that assertion to its three source types, retaining the exact five-rule check.
- Two live stdio MCP tests passed. The aggregate fixture response returned 27 observations and 13 incidents. Both syntax checks and both dependency checks passed. The advisory scan reported no known vulnerabilities.
- The frozen evaluator smoke passed. One compatible synthetic network record through the versioned route classified as normal using the active bundled model. The freeze manifest hash stayed `686c5a109fbbd9630a75de1b41d02a89126042321cc8da3e7e4fa65d7285b7c2`.
- Chrome passed at 1366×900 and 390×844. Each viewport exercised the legacy analyst flow and the new Coverage catalog, source health, live/fixture and detection filtering, keyboard evidence opening, expandable observations, analyst review, and sign-out. The viewer could inspect evidence and had no review form. The browser API failure state also passed.
- The independent agent handled telemetry QA. The lead completed the Coverage implementation and ran the separate real-browser pass after the delegated UI work did not deliver files.

## Gates and next work

Final verification had zero unresolved local test failures. Model acceptance is blocked by missing representative labeled telemetry and approved operating limits. Deployment acceptance is blocked by the unavailable Docker engine and authorized staging access. Rule effectiveness on connected operational sources is unverified for all 13 families. Detection windows group by source and entity, so activity spread across collectors or windows can be missed. Review decisions stay human-controlled. Additional upstream adapters must justify their normalized field and signal mappings.

Existing observations and reviews require no migration into the new tables. On rollback, stop the composed runtime and restart the original classifier-only entry point against the same protected database. Retain the additive tables and back up the database before any deployment replacement. The bundled model and the frozen candidate remain separate. Prior historical metrics remain 73.86% accuracy and 47.24% macro F1, with no new production or benchmark measurement in this feature phase.