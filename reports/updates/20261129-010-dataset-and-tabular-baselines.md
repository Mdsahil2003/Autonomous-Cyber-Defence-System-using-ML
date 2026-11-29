# Dataset intake and tabular baselines

2026-11-29. **67% verified (4 of 6 release gates).** Six source adapters and a grouped comparison pipeline are available. Only NSL-KDD was used for model training. Five modern exports, comparable feature provenance, and capture groups remain missing. See [sources, terms and field definitions](../../docs/DATASET_TRAINING.md).

The isolated environment used scikit-learn 1.5.2, LightGBM 4.6.0 and XGBoost 3.4.1. Fit/tune/check used the existing deduplicated, disjoint development partitions. One-hot and numeric transforms fit on 75,570 fit rows. Each calibrated policy used the tuning split for temperature and rare-class thresholds. LightGBM and XGBoost used sample weights, and the weighted MLP used replication within fit only. Evaluation frequencies stayed natural. The check contains 199 R2L, 10 U2R and 13,467 normal rows.

| Model | R2L precision · recall | U2R precision · recall | False alerts / 10,000 normal | Macro F1 | CPU p95 | Fit time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| lightgbm unweighted | 169/267 · 169/199 | 0/42 · 0/10 | 305.19 | 71.21% | 21.36 ms | 14.16 s |
| lightgbm rare weighted | 195/196 · 195/199 | 8/13 · 8/10 | 5.20 | 93.58% | 9.56 ms | 6.77 s |
| xgboost unweighted | 196/197 · 196/199 | 10/21 · 10/10 | 8.91 | 92.63% | 12.20 ms | 25.23 s |
| xgboost rare weighted | 196/203 · 196/199 | 10/22 · 10/10 | 14.11 | 91.93% | 11.72 ms | 55.82 s |
| mlp unweighted | 177/201 · 177/199 | 6/10 · 6/10 | 54.95 | 89.36% | 13.52 ms | 13.39 s |
| mlp rare weighted | 188/220 · 188/199 | 9/16 · 9/10 | 54.21 | 91.47% | 10.10 ms | 10.34 s |

Unweighted XGBoost recovered 196 R2L and 10 U2R with 12 normal false alerts. Frozen recovered 198 and 10 with 33. The new models expose useful precision and false-alert tradeoffs on this development split. Candidate promotion still needs representative validation. LightGBM unweighted and MLP weighted found no threshold policy meeting the tuning budget and were scored with their argmax fallback. The provisional limit is 50 false alerts per 10,000 normal observations.

```powershell
py -3.12 -m venv .training-venv
$p = '.\.training-venv\Scripts\python.exe'
& $p -m pip install --quiet --upgrade 'pip>=26.2'
& $p -m pip install -r requirements-soc.txt 'xgboost>=2,<4'
& $p -X utf8 -B src/soc_multi_dataset.py --output reports/updates/20261129-010-dataset-inventory.json
& $p -X utf8 -B src/soc_tabular_baselines.py --output reports/updates/20261129-010-tabular-metrics.json --scores .training-data/boosted-scores.npz
```

[Dataset inventory](20261129-010-dataset-inventory.json) and [raw baseline metrics](20261129-010-tabular-metrics.json) record source and intermediate score hashes, split fingerprints, classification reports, confusion matrices, calibration loss, CPU latency and cumulative process peak memory. Independent QA exercised synthetic grouped transfer and found that swapped feature bindings were accepted. The final adapter rejects that swap and normal-only comparisons. QA verified the corrections with synthetic files. Synthetic adapter checks provide no modern-dataset accuracy evidence.

The sealed holdout, approved limits, Docker host and authorized staging remain open. No active-model or serving changes occurred in this phase.