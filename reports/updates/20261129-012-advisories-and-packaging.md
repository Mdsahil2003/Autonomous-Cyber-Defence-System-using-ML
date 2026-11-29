# Rare-attack advisories and runtime packaging

2026-11-29. **67% verified (4 of 6 gates).** The Coverage dashboard now presents R2L and U2R advisories with source event IDs, observation times, model versions, raw scores, evidence limitations, and attributed review.

Versioned compatible network ingestion writes advisories in the same SQLite transaction as the telemetry. One advisory groups rare observations by source, peer, mode and five-minute UTC window. Retries preserve both counts and evidence. A score below 0.75 flags weak evidence. Related records with different output labels flag mixed classifications. The active runtime uses one classifier, so this cue addresses mixed event evidence. Each advisory is for analyst review. The most recent attributed review is displayed, and an analyst can append a fresh verdict after later evidence. No experimental model or dataset is loaded into serving.

## Advisory behavior and QA

- Ten normal synthetic predictions and one observation without model features produced zero advisories. Two related rare predictions, one arriving out of order with a conflicting label and a retry, produced one advisory with zero duplicates.
- A benign lookalike deliberately misclassified by the test classifier produced one weak-evidence false advisory. An analyst recorded a false-positive verdict. This exercise measures the advisory workflow, with no estimate of real false-alert prevalence.
- Read tokens and viewers could inspect the evidence. Analyst browser sessions could review and persisted attribution across restart. Independent QA found that 100 earlier normal observations hid the later triggering rare record. The query now orders rare evidence first, and the regression passed.
- Chrome at 1366×900 and 390×844 used the active model on a rare fixture, verified evidence and attributed review, and retained the existing Coverage and classifier flows. The viewer could inspect and had no review form.
- The initial integration exposed an indentation error in route registration. Once fixed, the full API suite, both live MCP checks and the frozen evaluator smoke passed. The subsequent evidence ordering change passed all three targeted advisory cases. The final integrated suite passed all 21 tests. Serving dependency integrity and advisory checks passed.

```powershell
$p = '.\.soc-venv\Scripts\python.exe'
& $p -X utf8 -B -m unittest discover -s tests -v
& $p -X utf8 -B -m unittest discover -s tests -p test_advisories.py -v
& $p -X utf8 -B tests/smoke_mcp.py
& $p -X utf8 -B tests/model_evaluator_smoke.py
node --check static/advisories.js
node --check tests/browser_smoke.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
& $p -m pip check
& $p -m pip_audit --local --timeout 10 --progress-spinner off
Get-Command docker -ErrorAction SilentlyContinue
```

The image configuration includes the advisory Python module and browser script under the existing non-root Waitress runtime. It keeps offline trainers, scores and raw datasets out of the build context. Existing persistent storage, health checks and runtime secret configuration apply. Container build, image digest, replacement/restart and staging remain unverified without Docker and an authorized target. Existing databases add advisory tables on startup, and the previous runtime can continue to use the same SQLite file during rollback. See [telemetry and advisory operations](../../docs/TELEMETRY.md) and the [deployment runbook](../../docs/DEPLOYMENT_ACCEPTANCE.md).