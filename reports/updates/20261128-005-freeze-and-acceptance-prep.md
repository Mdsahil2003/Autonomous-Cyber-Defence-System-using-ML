# Freeze candidate and prepare release acceptance

2026-11-28. **67% verified (4 of 6 release gates, rounded).** Application/database, auth, frontend and integrations remain passed. Model quality and deployment remain blocked.

## Model acceptance

- Frozen offline pipeline and fitted preprocessing: `models/soc_acceptance_v1/candidate.joblib`. SHA-256 `ccba2cd67a0194856e72828336d3c056c7bdbe755ef0bf09d20d6d96838d29b1`.
- Freeze manifest: `models/soc_acceptance_v1/manifest.json`. SHA-256 `686c5a109fbbd9630a75de1b41d02a89126042321cc8da3e7e4fa65d7285b7c2`. It binds the 0.08/0.08 decision thresholds, classifier bytes, evaluator code, active baseline and preprocessing artifacts, historical inputs and package versions. The recorded runtime is Windows Python 3.12.1.
- The frozen pipeline exactly reproduced the development-check matrix, including 198/199 R2L, 10/10 U2R and 33 false alerts among 13,467 normal records. These measurements describe the development split. The prior 73.86% accuracy and 47.24% macro F1 describe the historical benchmark. Production metrics remain unmeasured.
- The evaluator reads the frozen pipeline without refitting it. Both models score the same sealed records, using the active baseline feature mapping. It reports both confusion matrices, precision, recall, false-positive rate, 95% Wilson intervals and warmed single-record classification latency. Latency excludes probability and explanation work performed by the serving wrapper and excludes HTTP and storage. The proposed design uses one representative row per independent group. The evaluator reports group counts and requires unique groups for its pass verdict.
- Synthetic QA verified paired scoring on five labels, wrong manifest hash rejection, cross-partition group rejection, and historical holdout rejection. Synthetic records do not supply production acceptance evidence. SHA-256 and declared provenance do not replace independent custody and label verification.
- The workspace search found historical NSL-KDD variants, previously used development files and a legacy log with generic fields. A sealed modern dataset with proven extraction parity and adjudicated labels is still required. No data adapter was applied.

See the [holdout collection and approval proposal](../../docs/MODEL_ACCEPTANCE.md). Proposed lower 95% bounds are 85% R2L recall and 90% U2R recall. The proposed upper false-positive bound is 0.5%, based on a provisional allocation of 50 false alerts per 10,000 normal decisions. The proposal also specifies 200 independent samples per attack class, 10,000 normal samples and 75 ms p95 classification on the target CPU. Approve or revise the operating assumptions and limits before scoring.

## Deployment acceptance

The localhost recovery smoke passed startup, graceful listener shutdown, disk restart, attributed review, SQLite backup/restore, bad configuration and missing-model degradation. The [staging runbook](../../docs/DEPLOYMENT_ACCEPTANCE.md) covers clean build, image ID, UID, readiness, TLS proxy and cookie settings, runtime secrets, container replacement, restore, and rollback.

Docker and alternative container engines were absent from PATH and the standard installation paths. The Docker service was absent and WSL reports that it is not installed. No staging setting or Git remote was found. A usable Docker host and authorized staging hostname, deploy access and secret injection path are required. There is no image ID or staging execution evidence at this stage.

## Reproduction and independent QA

```powershell
$env:PYTHONUTF8 = '1'
$python = '.\.soc-venv\Scripts\python.exe'
& $python -B src/soc_acceptance.py --freeze '<new-directory>'
Get-FileHash models/soc_acceptance_v1/manifest.json,models/soc_acceptance_v1/candidate.joblib
& $python -B tests/model_evaluator_smoke.py
& $python -B tests/release_recovery.py
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
node --check tests/browser_smoke.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
& $python -m pip check
& $python -m pip_audit --local --timeout 10 --progress-spinner off
Get-Command docker,podman -ErrorAction SilentlyContinue
Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
wsl --status
git remote -v
```

Six API tests, live MCP, evaluator and recovery smokes, Chrome desktop and mobile, and dependency resolution and advisory checks passed. Independent QA reviewed freeze, evaluator logic and host availability, confirmed dependency results, and exercised Chrome. Its first Chrome run selected the legacy environment and timed out. The SOC environment completed all flows but Windows Crashpad held a temporary file open at teardown. The browser harness now requests graceful CDP shutdown before process cleanup. The final run exited 0.

The active bundled model, live application and database schema remain unchanged. The frozen pipeline and evaluator are offline artifacts. Deployment rollback steps are in the staging runbook and remain to be exercised on authorized infrastructure.