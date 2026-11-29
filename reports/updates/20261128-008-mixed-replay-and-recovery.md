# Mixed replay and expanded recovery verification

2026-11-28. **67% verified (4/6 release gates).** Application/database, auth, frontend and integrations passed. Model acceptance and deployment remain blocked. All 13 families have synthetic replay evidence. Representative rule verification remains pending.

## Mixed labeled replay

Twenty rounds interleaved network, authentication, web, endpoint, email, outbound-transfer and cloud observations across unrelated entities. Older timestamps and explicit offset changes exercised delayed and out-of-order delivery. Every family had distinct positive scenarios, a benign case, and a below-signal or split-window positive designed to expose a miss. The false alerts came from deliberately alert-shaped benign DoS, repeated-failure and blocked-web cases. These are synthetic rule-behavior counts and do not estimate operational error rates. Exact supporting event IDs were checked through the HTTP evidence API for all 580 incidents.

| Family | Detected | Missed | Benign | False alerts | Duplicates | Grouping errors | Trigger commit p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Denial of service | 40 | 20 | 40 | 20 | 0 | 0 | 63 ms |
| Reconnaissance | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Repeated authentication failures | 40 | 20 | 40 | 20 | 0 | 0 | 63 ms |
| Suspicious sign-in | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Suspicious web activity | 40 | 20 | 40 | 20 | 0 | 0 | 63 ms |
| Malware | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Ransomware | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Endpoint privilege change | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Lateral movement | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Phishing | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Unusual egress | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |
| Cloud identity misuse | 40 | 20 | 20 | 0 | 0 | 0 | 78 ms |
| Cloud privilege change | 40 | 20 | 20 | 0 | 0 | 0 | 63 ms |

The four aggregate misses used separated five-minute windows. The other misses lacked the triggering upstream risk or severity signal. Improving these blind spots would require a wider window design or richer upstream signals and representative data to measure the resulting false alerts. See the [raw replay metrics](20261128-008-mixed-replay-metrics.json).

## Local operations

- Waitress on Windows accepted 1,760 original observations, suppressed 1,100 retries, rejected 13 incomplete records and rejected 13 unauthorized submissions. The active replay took 144.453 seconds at 12.18 accepted records/s including pacing and retries. It serviced 22.85 accepted records/s during original-request time and had 63 ms p95 ingest response latency. Measured latency includes HTTP and committed rule evidence for the threshold-completing observation. It excludes time spent waiting for earlier evidence and optional classifier inference.
- Maximum individual server-process working set was 442,015,744 bytes (421.5 MiB). SQLite grew from 49,152 to 864,256 bytes after clean shutdown, an increase of 815,104 bytes (796 KiB) including additive table creation. This is a serial localhost run, with a 30 ms pause after each accepted submission plus duplicates.
- Restart checkpoint and restored online backup each contained 880 observations, 290 incidents and one attributed review. Restart preserved the exact checkpoint data. Resumed replay reached 1,760 observations, 580 incidents and one review in the active database, while the restored copy remained at its checkpoint. Both restarted services passed readiness.
- The outage drill aged receipts in a disposable database, verified that dependent auth detections showed an unavailable live source, then verified recovery after new valid observations. Coverage now displays explicit last-received times and the awaiting or stale sources on each affected family.
- Structured telemetry diagnostics emitted accepted, rejected, duplicate-suppressed and stale-source records. The failure-injection test forced a correlation SQL error, checked HTTP 503 and zero partial writes, then verified a clean retry. Diagnostic records omit bearer values and identifying payload data. The replay checked that generated credentials were absent from service logs.

## Release prerequisites

- Model acceptance remains blocked. The workspace has the previously used NSL-KDD files, synthetic replay fixtures, and a legacy log without the required telemetry schema. Acceptance needs an untouched export representative of the intended deployment, all 41 compatible measured features, stable row and group IDs, UTC observation time, independent five-class labels, a verified extraction mapping and provenance, sufficient independent class support, an overlap review and approved operating limits. See the [holdout specification and proposal](../../docs/MODEL_ACCEPTANCE.md). The synthetic frozen evaluator smoke passed. The bundled classifier and freeze remained intact. Historical model metrics remain 73.86% accuracy and 47.24% macro F1.
- Deployment remains blocked. No Docker-compatible executable, Docker service, usable WSL subsystem or authorized staging setting was found. The configured Git origin is a source repository. Container build, replacement, secret injection, proxy/TLS, volume recovery and rollback still require a usable Docker-capable host and an authorized staging target. See the [staging runbook](../../docs/DEPLOYMENT_ACCEPTANCE.md).

## Reproduction and independent QA

```powershell
$p = '.\.soc-venv\Scripts\python.exe'
& $p -X utf8 -B tests/mixed_replay.py --rounds 2 --interval-ms 0
& $p -X utf8 -B tests/mixed_replay.py --rounds 20 --interval-ms 30 --output reports/updates/20261128-008-mixed-replay-metrics.json
$env:PYTHONUTF8 = '1'
& $p -B -m unittest discover -s tests -v
& $p -B tests/smoke_mcp.py
& $p -B tests/model_evaluator_smoke.py
node --check static/coverage.js
node --check tests/browser_smoke.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
& $p -m pip check
& $p -m pip_audit --local --timeout 10 --progress-spinner off
Get-FileHash src/soc.py,models/threat_detector_rf.pkl,models/soc_acceptance_v1/manifest.json
Get-Command docker,podman,nerdctl -ErrorAction SilentlyContinue
Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
wsl --status
git remote -v
```

**26 local checks passed, zero unresolved verification failures, two release gates blocked.** Counts include 16 API/SQLite cases, two live MCP cases, one frozen evaluator smoke, two syntax checks, one Chrome run across desktop and mobile, two dependency checks, and two replay sizes. Independent QA reproduced the two-round replay with 176 accepts, 110 suppressed retries, 58 incidents and one persisted review. It independently checked the release prerequisites and ran the baseline API and MCP suites. The final lead run included the additional diagnostics test. Chrome exercised receipt-time and source-dependency labels, filtering, evidence, analyst review and viewer restrictions.

No new database migration is required. Deployment rollback can restart the previous runtime against the same backed-up database. The next acceptance evidence is a representative holdout and a staged container run, while operational data is needed to decide whether to revise the rule signatures.