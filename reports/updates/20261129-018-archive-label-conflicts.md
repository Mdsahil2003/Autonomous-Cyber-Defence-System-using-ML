# Sentinel SOC — archive label conflicts and training cleanup

**2026-11-29 · 67% verified (4 of 6 gates). Hold production release.** Retain the existing training pipeline and active bundled classifier. The cleanup found zero additional fit records to remove and produced no measurable gain.

## Adjudication

| Capture | Original role | Confirmed duplicate-export groups | Confirmed genuine-repeat groups | Unresolved groups | Benign rows | Infiltration rows |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 2018-02-28 | Check | 0 | 0 | 6,601 | 6,602 | 6,602 |
| 2018-03-01 | Check | 0 | 0 | 5 | 5 | 5 |
| Total | Check | 0 | 0 | 6,606 | 6,607 | 6,607 |

The 13,214 physical rows carry the publisher's native `Benign` and `Infilteration` labels. They represent 13,212 distinct exact full-row fingerprints. Both captures have source-local second timestamps, protocol and destination port. Neither has a stable flow ID, endpoint addresses, or source port. The published corrected dataset documents significant infiltration label corruption and relabels from packet-capture endpoint evidence with a revised extractor. A verified one-to-one mapping to these original rows is missing. No individual label correction or duplicate-versus-repeat determination is supported. [Original capture schedule](https://www.unb.ca/cic/datasets/ids-2018.html) · [Corrected dataset findings](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html#11-infiltration)

The [version 1 conflict manifest](../../.training-data/018-archive-conflicts-v1.json) records each group's capture, record line references, source labels, timestamp, protocol, measured features and exact fingerprints. SHA-256 `d9d4cce15f75f4346ce886ced3ce04ddf1c22ad0f7cffe633587e89e2b715fea`. The source CSVs resolved to their existing verified hashes. The manifest is kept under ignored local training data.

## Fixed-input comparison

The cleanup uses the existing duplicate-fingerprint preparation and excludes known unresolved hashes from the fit cohort. Prepared fit and tune contain 148,079 and 117,777 vectors. Both contain zero exact manifest matches, and the prepared fit already has zero repeated full-row fingerprints. Baseline and variant fit inputs were exactly equal, so one deterministic rerun covers both. It reproduced all 16 prior non-timing operating-point results, weights and cutoffs. Both policies use the same tune-only ceiling of 50 false alerts per 10,000 benign observations.

The raw bounded sample contained 7,036 physical row matches to the manifest. Sixty-six of the original 114,255 prepared check vectors retained an ambiguous row as their representative. The fixed eligible subgroup excludes those 66 for both versions and leaves 114,189 vectors. Its normal and benign UDP denominators match the full reference. The subgroup comparison does not overwrite the original report.

| Weighted LightGBM at the shared budget | Original fixed check, both versions | Fixed eligible subgroup, both versions |
| --- | ---: | ---: |
| Attack recall | 2,269/66,123 (3.4315%) | 2,269/66,057 (3.4349%) |
| Attack precision | 2,269/2,328 (97.47%) | 2,269/2,328 (97.47%) |
| Overall false alerts | 59/48,132 (12.26 per 10,000) | 59/48,132 (12.26 per 10,000) |
| Benign source-coded UDP false alerts | 1/6,856 (1.46 per 10,000) | 1/6,856 (1.46 per 10,000) |
| Normal precision | 48,073/111,927 (42.95%) | 48,073/111,861 (42.98%) |
| Normal recall | 48,073/48,132 (99.88%) | 48,073/48,132 (99.88%) |
| Bot generic attack recall | 2,134/2,604 (81.95%) | 2,134/2,604 (81.95%) |
| Infiltration generic attack recall | 135/63,519 (0.21%) | 135/63,453 (0.21%) |
| Macro F1 | 0.33349 | 0.33365 |

The 66 ambiguous check vectors did not add any detections or false alerts. The small apparent recall increase comes from the smaller subgroup denominator. The binary output supports precision for Normal and Attack. Bot, Infiltration, and LOIC-UDP subtype precision cannot be computed from a binary prediction. LOIC-UDP remains fit-only, with no independent positive capture for recall verification. [Full reference metrics](20261129-016-archive-model-metrics.json) · [Fixed eligible metrics](20261129-018-training-cleanup-metrics.json)

Separately, weighted LightGBM produced one alert across 6,601 unresolved February 28 groups and zero across five March 1 groups. The other seven budget-tuned policies flagged zero. The 6,606 groups contain 120 distinct three-feature vectors, including 24 that appear as different observations in fit. These alert counts describe workload on ambiguous exports rather than performance against verified labels.

## Verification

```powershell
$p = '.\.training-venv\Scripts\python.exe'
& $p -X utf8 -B src/soc_archive_conflicts.py --archive archive --inventory reports/updates/20261129-016-archive-inventory.json --duplicate-audit reports/updates/20261129-017-duplicate-audit-metrics.json --output .training-data/018-archive-conflicts-v1.json
& $p -X utf8 -B src/soc_archive_conflict_compare.py --sample .training-data/016-archive-sample.csv --baseline reports/updates/20261129-016-archive-model-metrics.json --inventory reports/updates/20261129-016-archive-inventory.json --manifest .training-data/018-archive-conflicts-v1.json --output reports/updates/20261129-018-training-cleanup-metrics.json
$q = '.\.soc-venv\Scripts\python.exe'
& $q -X utf8 -B -m unittest discover -s tests -v
& $q -X utf8 -B tests/model_evaluator_smoke.py
& $q -X utf8 -B tests/smoke_mcp.py
Get-FileHash -Algorithm SHA256 models/threat_detector_rf.pkl,models/soc_acceptance_v1/manifest.json
```

Use fresh output paths for reruns. Independent QA verified both source hashes, 18 sampled physical line references, group counts, split isolation, and the eligible/ambiguous membership. QA recalculated the confusion matrices, precision, recall, macro F1 and benign UDP rates for all eight budget policies. Each eligible matrix differs from its original matrix only by the removal of 66 unflagged ambiguous rows. The one LightGBM alert in the separate ambiguity analysis was outside the 66 original prepared representatives. In a separate disposable API check, two identical observations with distinct IDs and two attributed reviews survived restart. Retrying the original ID suppressed only its retry. All 25 regression tests, the frozen evaluator smoke and both MCP checks passed. The existing MLP iteration-limit warnings recurred. The production model holdout remains sealed. Model acceptance still needs approved limits and a representative holdout. Container and staging verification remain separate open deployment work.
