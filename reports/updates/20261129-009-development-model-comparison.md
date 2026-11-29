# Rare-class development model comparison

2026-11-29. **67% verified (4 of 6 release gates).** Neither new candidate improved the frozen candidate’s recall on both rare classes while staying within the provisional false-alert budget. Keep the bundled classifier active and the production release on hold.

## Data and split audit

No separately supplied sanitized development set, sealed holdout, or approval record was found in the workspace or configured environment. The run used bundled NSL-KDD KDDTrain+ and the previously consulted KDDTest+ for historical stress. Both source hashes are recorded in the [metrics file](20261129-009-development-model-metrics.json). The raw training file contains 125,973 observations with 67,343 normal, 45,927 DoS, 11,656 Probe, 995 R2L and 52 U2R labels. No missing cells or violations of the 41-feature serving contract were found. The class mapping is the existing five-class mapping, including its documented historical taxonomy limitations.

The data has 16 repeated feature vectors and 14 rows in groups with conflicting labels. Removing conflicting groups and deduplicating removed 23 rows total. The files lack collection timestamps and incident group IDs. Split stratified by class after that audit, with zero exact-vector overlap between splits. The fit, threshold-tuning and development-check partitions were 60/20/20, using seeds 42 and 91. Fit support was 597 R2L and 30 U2R, tuning support 199 and 11, and check support 199 and 10. The check was used in prior model development. The source-reconstructed legacy fit shares 18,261 of the 25,190 current check rows. The bundled pickle has no attested fitted row manifest, so its common-split scores are descriptive.

## Development check

The new Random Forest used fixed weights 1/1/1/8/32 for normal/DoS/Probe/R2L/U2R. Extra Trees used balanced weights and out-of-fold sigmoid calibration over three fit-only folds. Threshold pairs were chosen on the tuning partition, prioritizing the lower rare-class recall, then combined recall and macro F1 under a provisional point budget of 50 false alerts per 10,000 normal records. Selected R2L/U2R thresholds were 0.20/0.02 and 0.02/0.04. The frozen policy used 0.08/0.08. Timings measure warmed single-record preprocessing and classification on 80 sampled rows per model.

| Model | R2L precision · recall | U2R precision · recall | False alerts · per 10,000 normal | Macro F1 | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Bundled (descriptive) | 196/196 · 196/199 | 10/11 · 10/10 | 1 · 0.74 | 98.89% | 82.86 ms |
| Frozen | 198/224 · 198/199 | 10/17 · 10/10 | 33 · 24.50 | 93.44% | 18.22 ms |
| Weighted Random Forest | 197/209 · 197/199 | 10/53 · 10/10 | 54 · 40.10 | 85.55% | 17.73 ms |
| Balanced Extra Trees + sigmoid | 196/209 · 196/199 | 8/11 · 8/10 | 25 · 18.56 | 94.34% | 18.88 ms |

There were 13,467 normal check rows. Weighted Random Forest added 21 false alerts, missed one more R2L example and generated 43 U2R false positives. Calibrated Extra Trees removed eight false alerts and improved macro F1, but missed three R2L and two U2R rows, all as normal. Frozen missed one R2L as normal and recalled all ten U2R rows. Keep the frozen candidate for further investigation. The small U2R sample gives limited evidence.

## Historical stress after development selection

Excluded 664 exact development matches, leaving 21,880 historical rows including 9,606 normal, 2,856 R2L and 360 U2R. The policies and thresholds were already selected on development data.

| Model | R2L precision · recall | U2R precision · recall | False alerts · per 10,000 normal | Macro F1 | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Bundled | 204/206 · 204/2856 | 14/20 · 14/360 | 263 · 273.79 | 51.87% | 83.32 ms |
| Frozen | 685/715 · 685/2856 | 18/33 · 18/360 | 258 · 268.58 | 57.15% | 28.03 ms |
| Weighted Random Forest | 322/328 · 322/2856 | 38/470 · 38/360 | 266 · 276.91 | 54.90% | 17.71 ms |
| Balanced Extra Trees + sigmoid | 177/186 · 177/2856 | 18/31 · 18/360 | 270 · 281.07 | 52.76% | 20.91 ms |

Frozen still missed 2,171 R2L and 342 U2R rows, mostly labeled normal by the model. Every policy exceeded the provisional 50-per-10,000 budget. Weighted Random Forest recalled more U2R rows on this historical slice and emitted 432 U2R false positives, compared with 15 for frozen. Full confusion matrices, normal false positives by predicted class, and rare false-negative destinations are in the [metrics file](20261129-009-development-model-metrics.json). This previously consulted historical benchmark and the [13-family synthetic replay](20261128-008-mixed-replay-and-recovery.md) provide different evidence. Representative results for the other telemetry families remain unavailable.

## Verification and release decision

```powershell
$p = '.\.soc-venv\Scripts\python.exe'
& $p -X utf8 -B src/soc_development_compare.py --output reports/updates/20261129-009-development-model-metrics.json
& $p -X utf8 -B tests/model_evaluator_smoke.py
& $p -X utf8 -B -m unittest discover -s tests -v
& $p -X utf8 -B tests/smoke_mcp.py
Get-FileHash models/threat_detector_rf.pkl,models/soc_acceptance_v1/manifest.json
```

The first experiment failed when the calibration wrapper passed encoded labels to a string-keyed weight dictionary. Using the estimator’s balanced weighting resolved it. The final run, frozen evaluator smoke, 16 API/SQLite tests, and two MCP tests passed. Independent QA reviewed dataset availability and legacy provenance before its session limit. A separate lead verification recomputed matrix totals, per-class precision and recall, macro F1 and false-alert rates directly from the output matrices. The bundled model and freeze manifest hashes matched their previous values. No serving, evaluator or database changes were required.

The next development input is a sanitized compatible labeled export with more independently reviewed R2L and U2R groups, representative normal traffic, and documented benign lookalikes. Supply collection dates, grouping IDs, feature units and extraction version, and adjudicated label definitions. Supply a separate sealed export from a different period or environment and the approved limits and support plan from [MODEL_ACCEPTANCE.md](../../docs/MODEL_ACCEPTANCE.md). Final scoring remains pending both prerequisites. Deployment acceptance also remains open under the existing release decision.