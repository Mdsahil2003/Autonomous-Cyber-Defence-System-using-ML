# Sentinel SOC — project duplicate audit

**2026-11-29 · 67% verified (4 of 6 gates). Hold production release.** The bundled classifier remains active. The audit preserved the frozen artifacts, sealed holdout, input datasets, historical reports and analyst review history.

## File and dataset findings

The read-only inventory hashed 198 files (7,187,054,785 bytes), covering the ten archive CSVs, bundled datasets, offline caches, model manifests, Python, frontend assets, scripts, notebooks, tests, docs and configuration. It excluded Git internals, four virtual environment trees, bytecode, linked directories and private or holdout paths. Twelve SHA-256 groups each contained two paths. Ten are bundled NSL-KDD copies under `data/` and `data/nsl-kdd/`, one is the intentionally archived copy of the CIC development manifest, and one is the pair of directory placeholders. No archive CSV matched another file by SHA-256, and no code or configuration file had a byte-identical peer in scope. [Aggregate SHA-256 and per-file evidence](20261129-017-duplicate-audit-metrics.json)

- All ten archive hashes matched report 016. Excluding 59 repeated header lines, 16,232,943 export rows contained 410,707 excess identical records in 107,670 groups. A record comparison used a schema-tagged fingerprint of every exported field plus its native label. Omitting the label from that key found 6,606 matching export fingerprints with conflicting labels, covering 13,214 rows. February 28 accounted for 6,601 groups and March 1 for five. No exact label-excluded fingerprint occurred in two files. Most captures lack stable endpoint or session IDs, so these are export-field matches. Equal measurements, even with a second-level timestamp, can represent genuine separate observations.
- The four bundled NSL-KDD TXT alias pairs are byte-identical. The ARFF versions match their TXT sets after dropping difficulty and mapping to binary labels. The two `KDDTrain+.arff` files differ in bytes and have the same parsed feature-and-label multiset. The 20% train and Test-21 files are exact normalized row subsets of their respective full files. Preserve the bundled paths and compatibility fallback.
- Full NSL-KDD train and official test share 654 distinct feature vectors, accounting for 664 test row occurrences against raw training and 660 against cleaned training. Fifteen train vectors and 57 test vectors carry conflicting native labels within their respective files. The encoded `KDDTrain+Multi.csv` cache has 125,973 rows, including nine excess same-label rows and seven conflicting coarse-label vectors. Development fit/tune/check contain 75,570/25,190/25,190 rows with zero pairwise row index or normalized vector overlap. Treat the official NSL-KDD test as historical.
- Three NPZ score caches have different model and score members. Their identical label, tune-index and check-index members align the evaluations. The independent check verified finite 25,190×5 scores and split index order. The current preprocessing notebook and checkpoint share only one identical cell source, so both were retained. The four local environments `venv`, `.venv`, `.soc-venv` and `.training-venv`, Jupyter checkpoints and regenerated score caches were flagged for owner review and kept.
- Both telemetry fixtures had 27 distinct source/event IDs in total and zero exact retries or ID conflicts. Fixture/live scopes and purpose-specific test fixtures remain separate. Distinct event IDs preserve repeated network activity and reviews remain append-only.

## Preparation parity and consolidation

Source CSVs were preserved. The versioned preparation in `soc_archive_compare.py` still drops repeated full-row fingerprints, filters earlier-role vector matches, excludes within-role native-label conflicts and keeps one row per remaining model vector. The vector filter guards this benchmark against leakage. It does not define identity for live flows.

| Role | Sample rows before | Prepared rows | Full-row repeat removals | Earlier-role matches removed | Rows with conflicting native labels removed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fit | 247,501 | 148,079 | 15,794 | 0 | 15,634 |
| Tune | 328,033 | 117,777 | 122,412 | 84,183 | 377 |
| Check | 275,517 | 114,255 | 765 | 147,763 | 7,384 |

Distinct three-feature overlaps before preparation were 13,286 fit/tune, 10,061 fit/check and 9,062 tune/check. Each was zero after preparation. Full-row fingerprints had zero cross-role matches before filtering. The linked metrics give complete before/after native class distributions and all exclusion counts. All 1,730 archive LOIC-UDP rows remain fit-only on February 21. No independent LOIC-UDP recall was measured. [Preparation and class-count evidence](20261129-017-duplicate-audit-metrics.json)

The Coverage page's advisory script now reuses the page's identical request and DOM helpers. The archive comparison now uses the existing modern comparison's probability-to-log-odds routine. Public routes, compatibility launchers, migration behavior, requirement profiles, and Docker's context and copy allowlists were preserved. Both offline comparisons reproduced all non-timing results exactly. Weighted LightGBM remains at 2,269/66,123 detections, with 59 false alerts on 48,132 benign samples. No split was changed.

## Verification

```powershell
$p = '.\.training-venv\Scripts\python.exe'
& $p -X utf8 -B src/soc_duplicate_audit.py --inventory reports/updates/20261129-016-archive-inventory.json --output reports/updates/20261129-017-duplicate-audit-metrics.json
& $p -X utf8 -B src/soc_archive_compare.py --inventory reports/updates/20261129-016-archive-inventory.json --sample .training-data/016-archive-sample.csv --output .training-data/017-archive-parity.json
& $p -X utf8 -B src/soc_modern_compare.py --manifest .training-data/cic2018-development-v1/manifest.json --output .training-data/017-modern-parity.json
$q = '.\.soc-venv\Scripts\python.exe'
& $q -X utf8 -B -m unittest discover -s tests -v
& $q -X utf8 -B tests/model_evaluator_smoke.py
& $q -X utf8 -B tests/smoke_mcp.py
& $q -X utf8 -B tests/release_recovery.py
node --check static/coverage.js
node --check static/advisories.js
$env:SENTINEL_TEST_PYTHON = '.soc-venv/Scripts/python.exe'
node tests/browser_smoke.js
```

Use unused output paths. The duplicate scanner's first run failed because its completed fingerprint batch was not cleared and Windows retained a mapped scratch file. The corrected run clears each bounded batch and uses a compact in-memory index. It completed for all ten files. Both model reruns reproduced the previous MLP iteration-limit warnings.

All 25 regression tests, the frozen evaluator smoke, both MCP checks, both JavaScript syntax checks and the recovery smoke passed. Independent QA verified archive split exclusions, historical subsets, cache members and the exact duplicate reducer across a batch boundary. Chrome at 1366×900 and 390×844 passed Coverage, advisory evidence and attributed review, incident filtering, viewer restrictions and sign-out. A separate disposable API check submitted two otherwise identical observations under distinct event IDs, retried the first, and received 201, 201 and 200. Both observations remained after reopening the same database. The recovery smoke also preserved attributed reviews through restart and backup restore. Model acceptance and authorized deployment remain open.
