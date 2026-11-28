# Sentinel SOC workspace baseline and local repair

Recorded 2026-11-28. The specified workspace is a legacy Flask dashboard. Git reports the user profile as its root and has no tracked files under this workspace. No repository was initialized or staged. Development, independent QA, and ML baseline review ran in parallel.

## Release gates

Sentinel SOC v2 completion is 0% (0 verified / 6 gates × 100). The six gates come from the requested QA matrix. Legacy check results below are scoped to this checkout.

| Gate | Status | Evidence or missing input |
| --- | --- | --- |
| Unit and schema | Blocked | v2 API and test suite absent |
| Auth and permissions | Blocked | v2 identity and token implementation absent |
| Integration and contracts | Blocked | v2 API and stdio MCP server absent |
| Database and concurrency | Blocked | Legacy store uses in-memory deques. v2 SQLite code and migrations absent |
| Browser and accessibility | Blocked | v2 dashboard unavailable. Legacy script parses, with interaction and responsive layout unverified |
| Deployment and performance | Blocked | v2 Dockerfile and deployment target unavailable. Docker was not found on PATH |

Model and data quality, reported separately, remains blocked for production. The historical reference reports 73.87% accuracy, 47.87% macro F1, 73.30% accuracy excluding exact matches, 0.31% R2L recall, and 2.99% U2R recall on 22,544 test rows. These supplied measurements were not reproduced. No new accuracy estimate was recorded.

## Changes and verification

- `static/script.js` restores the interrupted 41-field array by moving the dashboard declarations outside it.
- `src/deploy.py` binds its direct launcher to 127.0.0.1 on port 5000 with Flask debug disabled.
- Local check totals are 3 passed after repair, 2 baseline failures observed, and 6 v2 gates blocked. The failed pre-repair JavaScript and first Python smoke attempts were rerun successfully.
- `node --check static/script.js` initially failed at line 124 with an unexpected const. It passed after repair.
- A Node stdin assertion extracted the ordered strings from the FEATURE_ORDER array, deep-compared them with models/feature_order.json, and verified 41 unique names. Passed.
- Flask smoke initially exited during model warm-up on redirected cp1252 output. The UTF-8 rerun returned HTTP 200 for all four paths, reported 41 features, and classified all five bundled startup samples as expected. Bundled samples are a smoke check.

Reproduce the Flask smoke from the workspace in PowerShell.

```powershell
@'
import sys
sys.path.insert(0, "src")
from deploy import app
with app.test_client() as client:
    for path in ("/", "/health", "/api/events", "/static/script.js"):
        response = client.get(path)
        assert response.status_code == 200, (path, response.status_code)
    assert client.get("/health").json["features_required"] == 41
'@ | .\.venv\Scripts\python.exe -X utf8 -B -
```

## Data and model findings

The read-only CSV audit counted 125,973 training rows and 22,544 official benchmark rows. There are 664 benchmark rows with exact 41-field training matches. Legacy preprocessing fits categorical encoders before its row split. Legacy training derives ensemble weights and reports scores on the same split. The local taxonomy maps unknown labels to normal, so comparable class-level results require an explicit mapping audit. Final acceptance needs representative modern telemetry with independently checked labels, time/source/group IDs, provenance for all model features, and an untouched holdout. Set class-specific recall and false-alert thresholds before using that holdout.

## Blockers and next work

Make the intended Sentinel SOC v2 checkout available, with its project-level Git history and model evaluation artifact. Reproduce the five API tests and two live MCP calls there. The legacy app still lacks the requested access controls and persistence, and its health endpoint includes fixed status strings. No Gmail action, production deployment, credential changes or schema changes were performed.

For local legacy verification use the existing virtual environment and UTF-8 mode. Stop the local server with Ctrl+C. Rollback consists of reversing the declaration move and launcher argument edit in the two source files. There is no database migration.
