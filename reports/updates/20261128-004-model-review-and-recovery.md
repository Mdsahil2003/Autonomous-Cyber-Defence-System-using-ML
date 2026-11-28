# Local recovery and rare-class model review

2026-11-28. **67% verified (4 passed / 6 gates).** Application and database, auth, frontend, and integrations passed. Model quality and deployment remain blocked on production evidence.

## Historical error analysis

The previous historical result remains 73.86% accuracy, 47.24% macro F1, 0.24% R2L recall and 0.28% U2R recall. A reproduction of its error breakdown found 2,866 of 2,885 R2L rows and 357 of 360 U2R rows predicted as normal. The training file contains 995 R2L and 52 U2R rows. Of the historical test rows, 686 R2L and 323 U2R belong to subtypes absent from training. Seen subtypes also fail. All 1,231 guess_passwd rows were missed, and only six of 944 warezmaster rows were recalled. The local mapping assigns 293 mailbomb rows to U2R, making that label definition consequential and deserving independent adjudication.

There were 16 duplicated training vectors, 57 duplicated historical test vectors, and 664 historical rows with exact training feature matches. Categorical values in the historical test were present in the full historical training file. The measured evidence supports class imbalance, subtype shift and normal-class confusion. Ambiguous mappings and weak coverage of host and authentication signals are hypotheses for additional error. The available sources cannot establish that these signals are available at production decision time. The legacy security log lacks the 41 named fields and an independently adjudicated five-class label.

## Training-only threshold comparison

After excluding exact duplicate or contradictory training vectors, each model fit on 60% of NSL-KDD training rows. Threshold tuning used a separate 20%, and candidate selection checked the remaining 20%. The 25,190-row development check includes 199 R2L and 10 U2R rows. The false-positive ratio uses all attack labels against normal rows. The 2.74% comparison cap comes from the historical benchmark. The production budget still requires operational approval.

| Model and decision rule | R2L recall / precision | U2R recall / precision | False alerts / normals | Macro F1 | Mean single-row latency |
| --- | ---: | ---: | ---: | ---: | ---: |
| Balanced Random Forest, argmax | 189/199 / 97.42% | 5/10 / 100.00% | 7/13,467 | 92.48% | 17.54 ms |
| Balanced Random Forest, thresholds 0.08 / 0.08 | 198/199 / 88.39% | 10/10 / 58.82% | 33/13,467 | 93.44% | 15.82 ms |
| Balanced Extra Trees, argmax | 189/199 / 96.43% | 5/10 / 83.33% | 13/13,467 | 91.52% | 18.41 ms |
| Balanced Extra Trees, thresholds 0.08 / 0.25 | 198/199 / 80.16% | 8/10 / 72.73% | 53/13,467 | 92.86% | 20.49 ms |

Random Forest with thresholds 0.08/0.08 is retained offline. Its development false-positive rate was 0.245%. Precision fell for both rare classes, and only ten U2R check rows support the estimate. Full confusion matrices, counts, breakdowns by subtype, and latency are in `models/soc_model_review.json`. The clean-environment rerun reproduced metrics outside timing. The current bundled model remains active and the dashboard communicates the rare-class limitation with manual review.

No fresh operational holdout was found. [Production holdout specification](../../docs/MODEL_ACCEPTANCE.md) provides the fields, provenance, labeling, time windows, sample-support rationale, and preregistration plan. The evaluator pins the fit recipe and software version, checks sealed input hashes, rejects historical input and overlapping groups, checks explicit UTC timestamps and the fit partition's category coverage, and writes confusion matrices. A synthetic scoring smoke verifies the process. Final acceptance requires an independently labeled holdout and approval of class recall limits and the analyst false-alert budget.

## Deployment and recovery

Fresh Windows Python 3.12, Waitress on dynamic loopback ports, generated credentials and a disposable SQLite database passed startup, readiness, attributed review, online backup during service, clean listener shutdown, restart persistence, backup restore with the expected rollback boundary, malformed configuration rejection, and recovery. A separate temporary source copy with the actual classifier file absent served liveness and authenticated stored data, returned 503 on readiness and ingestion, and left the active artifact in place. The corrected configuration subsequently returned readiness. Startup now rejects invalid cookie flags and equal read and ingest tokens. No database schema or data migration is required.

Docker is absent from PATH and the standard Docker Desktop installation path. WSL reports that it is not installed. No staging setting or Git remote was present, and no external deployment was authorized. Container build, replacement against a volume, container signal handling, and staging rollback still require a Docker-capable host and an authorized staging target. Local shutdown exercised Waitress server closure, so the Docker stop behavior remains separate.

## Commands and QA

Run from the workspace in PowerShell.

```powershell
$env:PYTHONUTF8 = '1'
$dir = Join-Path $env:TEMP ('sentinel-release-' + [guid]::NewGuid().ToString('N'))
py -3.12 -m venv $dir
$python = Join-Path $dir 'Scripts/python.exe'
& $python -m pip install --quiet --upgrade 'pip>=26.2'
& $python -m pip install --quiet -r requirements-soc.txt -r requirements-mcp.txt pip-audit
& $python -B src/soc_model_review.py --output '<new-development-result.json>'
& $python -B tests/model_evaluator_smoke.py
& $python -B tests/release_recovery.py
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
node --check static/soc.js
$env:SENTINEL_TEST_PYTHON = $python
node tests/browser_smoke.js
& $python -m pip check
& $python -m pip_audit --local --timeout 10 --progress-spinner off
Get-Command docker -ErrorAction SilentlyContinue
Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
wsl --status
git remote -v
```

- Six API tests passed, including SQLite lock contention, concurrent review, expiry, revocation and rollback. One live MCP smoke passed across two connections. Both Chrome viewports and viewer/API-failure checks passed. Dependency resolution and advisory scan passed.
- Independent QA reran the baseline API, MCP, Chrome and dependency check, reconciled all development matrices, and identified the UTC and category checks corrected before the final evaluator smoke.
- A verification command initially failed because an environment path had not been passed across tool calls. The explicit-path rerun reproduced the development metrics. An ad hoc PowerShell Python summary also failed on quoting. The JSON summary was read with ConvertFrom-Json instead.

To roll back the runtime changes, restore the previous startup configuration checks and dashboard status text. The offline evaluator does not change serving behavior. Keep production alerting pending until the two open gates have evidence.