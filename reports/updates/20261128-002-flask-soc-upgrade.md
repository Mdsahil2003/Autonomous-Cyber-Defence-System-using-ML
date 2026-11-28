# Sentinel SOC upgrade from the Flask workspace

2026-11-28. **67% complete (4 passed ÷ 6 release gates, rounded).** This update implements Sentinel SOC in the existing workspace. The previous baseline report remains in the history.

| Release gate | Result | Evidence |
| --- | --- | --- |
| Application and database | Pass | Real classifier ingestion, persisted raw features and prediction, attributed reviews, bounded pagination, readiness, restart, duplicate handling through classifier downtime, concurrent reviews, rollback, lock recovery, and backup/restore |
| Auth and credentials | Pass | Analyst/viewer separation, hashed passwords, one-hour sessions, expiry, logout and reset revocation, cookie flags, cross-origin rejection, throttling, scoped token rotation, and redacted runtime failures checked with disposable credentials |
| Frontend | Pass | Real Chrome at 1366×900 and 390×844 exercised sign-in, ingestion, validation, filter, details, review, sign-out, viewer restrictions, network error and keyboard dialog focus. Expanded root pass added keyboard form submission, pagination, and live readiness |
| Model quality | Blocked | Historical candidate evaluated. Production acceptance needs representative independently labeled telemetry, feature provenance, agreed thresholds and a sealed holdout |
| Integrations | Pass | Scoped HTTP ingest, invalid payload and unavailable classifier handling, and real stdio MCP with an unavailable database followed by recovery |
| Release and operations | Blocked | Clean Python 3.12 setup and local Waitress checks passed. Docker is unavailable. Container startup, external deployment, and longer soak remain unverified |

## Delivered

- `src/soc.py` is a dedicated Flask entry point at localhost port 5001. It persists telemetry and review history in a new SQLite/WAL file. The legacy launcher remains on port 5000 with its prior localhost repair.
- `templates/soc.html`, `static/soc.css`, and `static/soc.js` provide analyst and viewer dashboard states, event filters, details, and review attribution.
- `src/mcp_server.py` exposes aggregate `security_summary` and `model_validation` tools over local stdio using the [official Python MCP SDK client example](https://github.com/modelcontextprotocol/python-sdk/blob/main/examples/snippets/clients/stdio_client.py).
- `src/soc_benchmark.py` and `models/soc_benchmark.json` capture an isolated historical model experiment. Dashboard inference still uses the bundled classifier. Production alerting remains pending.
- `.env.example`, `requirements-soc.txt`, `requirements-mcp.txt`, `Dockerfile`, `.dockerignore`, `.github/workflows/sentinel.yml`, `AGENTS.md`, and `docs/SENTINEL.md` document and support setup and release checks. No shared deployment or Gmail connection was changed.

## Commands and results

Commands below ran in Windows PowerShell from the current workspace.

```powershell
py -3.12 -m venv .soc-venv
$env:PYTHONUTF8 = '1'
$python = '.\.soc-venv\Scripts\python.exe'
& $python -m pip install --quiet -r requirements-soc.txt -r requirements-mcp.txt
& $python -m pip check
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
node --check static/script.js
node --check static/soc.js
node --check tests/browser_smoke.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
& $python -B tests/load_soc.py
git check-ignore -- .env .secrets/example-token .soc-venv/example
rg -n 'SENTINEL_.*TOKEN=.+|BEGIN [A-Z ]*PRIVATE KEY' -- .env.example src/soc.py src/mcp_server.py static/soc.js templates/soc.html Dockerfile .github/workflows/sentinel.yml
Get-Command docker,gitleaks -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -X utf8 -B src/soc_benchmark.py --output models/soc_benchmark.json
```

- Final automated results included six passing API tests, one passing live MCP test with four tool invocations across two connections, and three passing syntax checks. Chrome passed desktop and mobile workflows plus viewer/API failure coverage. Waitress completed 64 authenticated reads and eight authenticated writes at concurrency eight, stored eight rows, and recorded 1,312.0 ms p95 for the mixed batch.
- The independent QA agent repeated the API suite in the original Python 3.11 environment and the real Chrome smoke. The lead repeated the expanded browser suite and API/MCP smoke in the clean 3.12 environment. Frontend development was delegated. The lead handled ML as a separate pass because the agent thread limit prevented adding the ML workstream.
- The first API run exposed metadata in the fixture outside the 41-field contract and a rollback test that tripped a foreign-key constraint before simulating rollback. The fixture now extracts only the named fields and the rollback test changes a role in a transaction before raising. Startup logging now uses ASCII arrows to avoid the observed redirected Windows error. Idempotent retries now check stored results before checking classifier availability.
- Chrome's first desktop keyboard attempt timed out. The harness focused the page and supplied the native Enter and text fields to Chrome's keyboard event. The rerun passed. Keyboard coverage includes activation and focus restoration. A full assistive-technology audit remains open.
- The first MCP result used a text payload and a follow-up rejected an untyped dict schema. Explicit structured output and typed dictionary annotations resolved both issues.
- `pip check` passed in the clean environment. Credential ignore rules matched all three paths and a targeted scan found no token assignments or private-key headers in the selected release files. Gitleaks was unavailable. The project folder remains untracked under a parent Git root, so these checks establish working-tree behavior. Release staging and CI execution need the intended repository root.

## Historical model results

| Metric | Offline candidate | Prior v2 reference |
| --- | ---: | ---: |
| Accuracy, 22,544 rows | 73.86% | 73.87% |
| Macro F1 | 47.24% | 47.87% |
| Accuracy excluding 664 exact matches | 73.28% | 73.30% |
| R2L recall | 0.24% (7/2,885) | 0.31% |
| U2R recall | 0.28% (1/360) | 2.99% |
| False-positive rate | 2.74% (266/9,711) | — |

The benchmark verified both source hashes, excluded 23 training rows including 14 with conflicting labels, and used a 25,190-row development validation split. Balanced Random Forest won among four candidates. Single-row inference averaged 17.36 ms and batch scoring averaged 0.0041 ms per row in the benchmark process. Confusion matrices, per-class precision and recall, counts and development results are in `models/soc_benchmark.json`. Taxonomy differences can affect comparison with the supplied reference. The model has no calibration or abstention policy. Rare-class false negatives keep production alerting pending.

## Rollout and remaining work

Start a new database and provision an analyst through the interactive account command in the [operations guide](../../docs/SENTINEL.md). No legacy data migration runs at startup. For rollback, stop the SOC process and retain its SQLite database and backup in private storage. The original demo uses its existing schema and launcher.

Next release work is to verify Docker build and startup on a host with Docker, establish the intended repository root for CI and release scans, and repeat recovery and load checks on the deployment target. Model acceptance needs independently labeled operational telemetry, source and time identifiers, feature coverage evidence, and pre-agreed recall and false-alert criteria reflecting the analyst queue capacity.