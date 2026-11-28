# Sentinel SOC

Sentinel SOC is a local analyst workspace for defensively collected NSL-KDD-shaped telemetry. The Flask app reuses the bundled legacy classifier and persists raw telemetry, predictions, and append-only attributed reviews in SQLite. The independently trained offline candidate is available for evaluation in the benchmark report. Production alerting is pending model validation.

## Setup on Windows

From the project root in PowerShell:

```powershell
py -3.12 -m venv .soc-venv
$env:PYTHONUTF8 = '1'
$python = '.\.soc-venv\Scripts\python.exe'
& $python -m pip install --upgrade 'pip>=26.2'
& $python -m pip install -r requirements-soc.txt -r requirements-mcp.txt
& $python -B src/soc.py account local-analyst analyst
& $python -B src/soc.py account local-viewer viewer
& $python -B src/soc.py serve
```

Open http://127.0.0.1:5001. The existing legacy demo remains available through its original launcher on port 5000. `--db <path>` before the subcommand selects a different database. Disposable QA accounts use independent databases. Stop a foreground server with Ctrl+C.

## Settings and access

See [.env.example](../.env.example) for environment names. The process reads settings at runtime. Use an OS credential manager or deployment secret manager to hold retrievable production tokens and inject them at launch. Use private ignored storage for project-issued token files or the default database. Never supply secrets in command-line arguments, URLs, browser fixtures, or release notes.

The account command prompts for passwords and stores salted scrypt hashes. Updating a password or role revokes that account's sessions. Browser sessions last one hour. Logout deletes the session server-side. Session cookies are HttpOnly and SameSite Strict. Enable `SENTINEL_SECURE_COOKIE=1` on a verified HTTPS deployment. Failed sign-ins share a rolling ten-attempt budget per client address over five minutes. Successful sign-ins also consume that budget.

HTTP clients use distinct `SENTINEL_READ_TOKEN` and `SENTINEL_INGEST_TOKEN` values. Rotation replaces the appropriate runtime secret and restarts the service. Analysts can submit and review. Viewers can list and inspect. Ingest tokens can submit only. Read tokens can list and inspect. Reviews require a browser analyst identity. Cross-origin writes are rejected. No email operation is configured. If Gmail is later authorized, use minimal-scope OAuth or the approved connector and keep refresh credentials in the credential manager.

## HTTP contract

| Method and route | Contract |
| --- | --- |
| GET `/health` | Process liveness |
| GET `/ready` | Database and classifier readiness, with 503 on degradation |
| POST `/soc/api/login` | JSON username and password, sets the session cookie |
| GET `/soc/api/session` | Signed-in username and role |
| POST `/soc/api/logout` | Revokes session and clears cookie |
| GET `/soc/api/events` | Read access. Optional label, limit 1–100 and offset 0–1,000,000 |
| POST `/soc/api/events` | Ingest access. Body contains one `features` object |
| GET `/soc/api/events/<id>` | Read access. Raw features, model version, submitter and review history |
| POST `/soc/api/events/<id>/reviews` | Analyst access. JSON verdict and note up to 2,000 characters |

Telemetry v1 uses the 41 names in [feature_order.json](../models/feature_order.json). Supply the three categories as raw strings from [feature_mappings.json](../data/feature_mappings.json). Counts are nonnegative integers up to 2^53−1. Rates are finite numbers in [0,1]. Missing, extra and unknown fields are rejected. The JSON body limit is 16 KiB. Successful submissions return 201. An optional `Idempotency-Key` replays the original response with 200 for the same serialization and submitter, including during classifier downtime, or returns 409 when reused for different telemetry. Submitter identity and prediction metadata are server-assigned. Review verdicts are `confirmed`, `false_positive`, or `needs_follow_up`.

## Storage and operations

SQLite initializes accounts, sessions, login attempts, events, and reviews in WAL mode. Event pagination is newest-first. Review writes append rows with a server timestamp. The event list and detail reads each use a consistent snapshot. A busy write returns a generic 503 after the connection's three-second lock budget. Back up with SQLite's online backup API. For restore, stop the service, keep the original database and its WAL/SHM sidecars together, point `SENTINEL_DB_PATH` at a restored copy, and verify readiness and event and review counts before traffic resumes. The backup holds sensitive telemetry, review notes and session hashes. Restrict access accordingly.

```powershell
& $python -c 'import sqlite3,sys; a=sqlite3.connect(sys.argv[1]); b=sqlite3.connect(sys.argv[2]); a.backup(b); b.close(); a.close()' $env:SENTINEL_DB_PATH '<new-backup-path>'
```

MCP exposes `security_summary` and `model_validation` over stdio via `src/mcp_server.py`. The database connection opens in read-only mode. The summary contains aggregate counts. The model tool identifies the offline candidate benchmark and its acceptance status. Run the MCP process under an account allowed to read the configured database. The stdio client is the process boundary.

For a local container deployment, build the included Dockerfile, provision an account using the same named volume as the service, and publish only to loopback.

```powershell
docker build -t sentinel-soc-local .
docker run --rm -it -v sentinel-soc:/var/lib/sentinel sentinel-soc-local python src/soc.py account local-analyst analyst
docker run --rm -p 127.0.0.1:5001:5001 -v sentinel-soc:/var/lib/sentinel sentinel-soc-local
```

The container uses Waitress and a non-root user. A target deployment still needs TLS, trusted proxy configuration, access to the volume and secrets, backup/restore checks, and a deployment smoke. Roll back by stopping the SOC service and retaining its database in private storage. The legacy Flask demo uses its existing schemas and assets.

## Verification and model evaluation

```powershell
& $python -B -m unittest discover -s tests -v
& $python -B tests/smoke_mcp.py
node --check static/soc.js
$env:SENTINEL_TEST_PYTHON = $python
node tests/browser_smoke.js
& $python -B tests/load_soc.py
& $python -m pip check
& $python -B src/soc_benchmark.py --output models/soc_benchmark-rerun.json
```

The recorded historical benchmark used Python 3.11 and scikit-learn 1.4.2. The SOC runtime requires scikit-learn 1.5.2, which matched the bundled classifier scores to ten decimal places across the historical test set. The benchmark verifies source hashes, removes conflicting and duplicate 41-feature training rows, selects among two tree families and two weighting options by development macro F1, and evaluates the selected candidate on the historical file. Labels with unknown mapping fail the audit. The local label mapping affects rare-class denominators. Full confusion matrices, counts, false-positive rates and latency are in [soc_benchmark.json](../models/soc_benchmark.json). Fresh deployment-specific telemetry, independent labels and class-level criteria agreed before final scoring are required for production acceptance.
The current development comparison and preregistration procedure are described in the [production holdout specification](MODEL_ACCEPTANCE.md). The dashboard displays the historical rare-class recall limitation while the bundled classifier remains active. Startup rejects malformed secure-cookie settings and equal read and ingest tokens. The localhost restart and online backup/restore smoke is available through `tests/release_recovery.py`.

Use the [multi-source telemetry runtime](TELEMETRY.md) for the Coverage page, incident evidence and replay. Account provisioning still uses src/soc.py, and the container starts the composed runtime.