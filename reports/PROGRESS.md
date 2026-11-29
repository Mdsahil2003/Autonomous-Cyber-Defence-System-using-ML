# Sentinel SOC progress

## Release decision — 2026-11-28

**67% verified (4 of 6 gates). Hold the production release.** Carry forward all 26 passing local checks. Synthetic replay exercised 13 detection families, accepted 1,760 observations, suppressed 1,100 retries, and recorded zero duplicate incidents or grouping errors at 63 ms ingest p95. Local restart and backup restore preserved incident evidence and review attribution. [Verification report](updates/20261128-008-mixed-replay-and-recovery.md) · [Raw metrics](updates/20261128-008-mixed-replay-metrics.json)

- **Model acceptance — blocked.** The workspace needs a sealed, representative labeled CSV with all 41 compatible measured features, stable row and group IDs, UTC observation times, provenance and independent label support. It also needs the approved JSON plan binding the holdout and frozen manifests to the operating limits. Once available, verify provenance and overlap, then run the frozen comparison below. Pass evidence is paired results for the candidate and bundled baseline on the same rows, with class counts, per-class precision and recall, false-alert count and rate, confidence intervals and p95 classification latency. The candidate must meet each approved limit. Keep the bundled classifier active pending that result. [Model acceptance specification](../docs/MODEL_ACCEPTANCE.md)
- **Deployment acceptance — blocked.** A usable Linux Docker engine and an authorized staging endpoint with deployment access, runtime secret injection and persistent storage are missing. Once available, run `docker version`, `docker build --pull --no-cache -t sentinel-soc:acceptance .` and the staging smoke and rollback runbook. Pass evidence is the tested image ID and recorded results for HTTPS readiness, runtime auth, persistence across container replacement, backup restore and rollback. [Deployment acceptance runbook](../docs/DEPLOYMENT_ACCEPTANCE.md)

```powershell
.\.soc-venv\Scripts\python.exe -X utf8 -B src/soc_model_review.py --holdout '<sealed.csv>' --plan '<approved-plan.json>' --development-results models/soc_model_review.json --freeze-manifest models/soc_acceptance_v1/manifest.json --output '<new-acceptance-result.json>'
```


2026-11-28. **67% complete (4 of 6 release gates passed, rounded).** The existing Flask workspace now includes a Sentinel SOC analyst app at localhost port 5001, durable SQLite telemetry and reviews, session and token access, a responsive dashboard, and two read-only MCP tools.

Application/database, auth, frontend, and integration gates passed locally. The six API tests, both live MCP tools, Chrome desktop/mobile workflows, and a short Waitress load smoke passed. Docker and target deployment verification remain blocked.

The offline historical candidate scored **73.86% accuracy** and **47.24% macro F1**. R2L recall was **0.24%** and U2R recall was **0.28%**. Production alerting remains pending a fresh representative holdout and pre-agreed criteria.

The dependency advisory scan passed after patching pip and scikit-learn and verifying bundled model score parity on all 22,544 historical rows.

Clean Windows restart, online backup and restore, invalid configuration, missing-model degradation and recovery passed. Docker and authorized staging are still needed to verify deployment.

The offline threshold candidate improved development-check R2L recall to 198/199 and U2R recall to 10/10, with 33 false alerts among 13,467 normal rows. The bundled model remains active. The production gate needs a sealed representative holdout and approved limits.

The offline candidate and evaluator are frozen. Paired synthetic scoring verified both models, 95% intervals and leakage controls. Model acceptance needs approved limits and an untouched operational holdout. Local recovery passed again, with container and staging verification pending access.

Versioned network, authentication and web telemetry passed phase-one ingest, replay, incident and review checks. Five families reproduced with synthetic fixtures.

The composed runtime now covers seven source types and 13 fixture-verified detection families. The Coverage workspace shows source health, incident evidence and analyst review. All 15 API/SQLite tests, both MCP smokes, Chrome desktop/mobile flows and dependency checks passed. Representative rule verification remains pending for all families.

A 20-round mixed replay verified all 13 families, exact incident evidence, source outage and recovery, HTTP diagnostics, and expanded SQLite restart and restore. It accepted 1,760 observations, suppressed 1,100 retries, and produced zero duplicate incidents or grouping errors. Model and deployment acceptance remain blocked.

The 2026-11-29 historical development comparison tested a weighted Random Forest and calibrated Extra Trees. The frozen candidate retained the strongest rare-class recall tradeoff on the common development check. Every policy exceeded the provisional false-alert budget on historical stress. Release remains at 67%, with the bundled classifier active.

Six offline dataset adapters and six tabular baseline runs are complete. The modern grouped comparison awaits verified compatible exports and capture groups. The active classifier remains in service.

Rare-attack advisories are available for compatible versioned network records, with deduplicated evidence and attributed analyst review. API, MCP and Chrome desktop/mobile verification passed. Docker build and staging remain unverified.

The archive label audit classified all 6,606 export groups as unresolved, with no evidence supporting individual corrections. Both affected captures are check-only, so the cleanup removed zero fit rows. The rerun preserved 3.43% recall and 12.26 false alerts per 10,000 benign observations at the original denominator. The existing training pipeline remains in use. Release remains at 67%.

[Archive label conflict adjudication and training comparison](updates/20261129-018-archive-label-conflicts.md)

The project duplicate audit found 12 byte-identical file pairs, 410,707 excess identical archive records, and 6,606 archive export fingerprints with conflicting labels. Source datasets were kept intact. The Coverage/advisory browser helpers and the offline calibration helper were consolidated. Both benchmark reruns reproduced the prior non-timing metrics, all local regressions and independent Chrome checks passed, and genuine repeat flows and analyst reviews persisted. Release remains at 67%.

[Project duplicate audit and QA](updates/20261129-017-project-duplicate-audit.md)

The archive scan verified ten CIC-IDS2018 files and 16,233,002 data lines. On the capture-separated historical check, weighted LightGBM led under the shared budget with 2,269/66,123 attacks detected, 59/48,132 overall false alerts, and 1/6,856 benign UDP false alerts. All labeled LOIC-UDP rows came from the previously inspected February 21 capture, so independent LOIC-UDP recall remains unverified. Release remains at 67%, with the bundled classifier active.

[Archive validation and capture-separated training](updates/20261129-016-archive-validation-and-training.md)

The three-feature CIC comparison now flags measurements outside its fit range for offline confidence review. It flagged 4/5,918 benign rows and 0/1,560 benign source-coded UDP rows on a separate capture. Two of the four already overlapped blend alerts at the recall-tuned setting. An independent compatible LOIC-UDP validation capture remains unverified, along with both release gates. Release remains at 67% with the bundled classifier active.

[Capture intake and range advisory verification](updates/20261129-015-loic-capture-and-range-advisory.md)

The LOIC-UDP audit reproduced all 244 misses. No LOIC-UDP appeared in fitting or threshold tuning, and every inspected record exceeded the fit forward-packet range. On a separate benign capture, the recall-tuned blend cut UDP false alerts to 4/1,560 from LightGBM's 1,283/1,560. Its overall 3,251/5,918 false alerts exceeded budget. An independent LOIC-positive check is still needed to verify a fix. Release remains at 67% with the bundled classifier active.

[LOIC-UDP diagnosis and false-alert stress](updates/20261129-014-loic-udp-diagnostics.md)

The first official modern comparison used sanitized ranges from three CIC-IDS2018 capture days. At the recall-tuned operating point, the fresh tree/MLP blend detected 4,373 of 4,617 attacks and produced 52 false alerts on 2,479 normal rows. It exceeded the provisional false-alert budget. The bundled model remains active and release remains 67% verified.

[Official CIC-IDS2018 comparison and QA](updates/20261129-013-modern-telemetry-comparison.md)  
[Advisory, browser QA, and packaging phase](updates/20261129-012-advisories-and-packaging.md)  
Offline neural benchmarks and a tuning-selected tree/neural blend ran on the historical development split. The blend recovered 196/199 R2L and 10/10 U2R with 16 normal false alerts. The bundled classifier remains active. Temporal studies need verified ordered data.

[Neural comparison, resource profiling, and blend QA](updates/20261129-011-neural-and-blend.md)  
[Dataset intake and tabular baseline phase](updates/20261129-010-dataset-and-tabular-baselines.md)  
[Development model comparison and QA](updates/20261129-009-development-model-comparison.md)  
[Mixed replay and expanded recovery verification](updates/20261128-008-mixed-replay-and-recovery.md)  
[Expanded telemetry, Coverage and QA](updates/20261128-007-expanded-telemetry-coverage.md)  
[Network, authentication and web phase](updates/20261128-006-network-auth-web.md)  
[Freeze, proposed acceptance, and staging readiness](updates/20261128-005-freeze-and-acceptance-prep.md)  
[Local recovery and rare-class model review](updates/20261128-004-model-review-and-recovery.md)  
[Dependency audit, fixes, and verification](updates/20261128-003-dependency-audit-fixes.md)  
[Upgrade, verification commands, and gate evidence](updates/20261128-002-flask-soc-upgrade.md)  
[Prior baseline and local repair](updates/20261128-001-baseline-and-local-repair.md)  
[Setup and operations](../docs/SENTINEL.md)