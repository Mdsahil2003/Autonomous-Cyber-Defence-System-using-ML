# Official CIC-IDS2018 development comparison

2026-11-29. **67% verified (4 of 6 release gates).** The first complete modern adapter-to-evaluation run used a bounded official capture sample. The bundled classifier stays active. No modern candidate met the provisional false-alert budget with useful detection on the later capture.

## Verified source and scope

The official CSE-CIC-IDS2018 processed CSVs came from the public Canadian Institute for Cybersecurity AWS release. A small header range confirmed the published columns before extracting twelve disjoint 256 KiB ranges from each capture. Each response was checked against its ETag, byte bounds and total size. Raw ranges were SHA-256 hashed in memory. Only six fields were written locally, consisting of three model features, native label, source timestamp and capture date. Raw source bytes were kept out of Git and Docker. The release permits use and redistribution with dataset attribution and the AWS link. [AWS registry](https://registry.opendata.aws/cse-cic-ids2018/) · [UNB dataset and license](https://www.unb.ca/cic/datasets/ids-2018.html)

| Capture | Full object bytes | Release ETag | Sampled source-local times | Valid sample rows |
| --- | ---: | --- | --- | ---: |
| 2018-02-15 | 375,945,899 | `eb1dc2ec76efe09c8995f28bfa4c8656-23` | 01:00:30–12:58:29 | 8361 |
| 2018-02-16 | 333,723,605 | `e68ef27c09c98ba91fe3c6b1108a18b9-20` | 01:18:03–10:36:33 | 10110 |
| 2018-02-21 | 328,893,673 | `3a1d6b804ba9f6a3085973c2fa425883-20` | 02:13:01–10:13:15 | 9935 |

SHA-256 of the 28,406-row sanitized CSV is `ff33693f8e5837ab6cad8d6b3184b746f188b6c85d5188daac48248b2752f9cd`. The [source provenance ledger](20261129-013-cic2018-provenance.json) contains the exact official object paths, modification dates and all 36 range hashes. Multipart ETags identify revisions. The checksum evidence covers fetched bytes and the sanitized CSV. Whole objects were outside this bounded sample.

The model consumes closed-flow duration in seconds, scaled from publisher microseconds, and observed forward and reverse packet counts. Those directions are defined by the initiating packet. The features require a completed flow or timeout. Capture date and timestamp were audit metadata. Additional identifiers, ports and protocol were excluded from the predictors. All accepted source rows matched their capture dates. [CICFlowMeter field definitions](https://github.com/ahlashkari/CICFlowMeter/blob/master/ReadMe.txt)

## Chronological split and results

Fit used Feb 15 (6,177 normal, 537 DoS). Tuning used Feb 16 (4,092 normal, 3,483 DoS). Check used Feb 21 (2,479 normal, 4,617 DoS). Duplicate and contradictory vectors were removed within each day. Exact vectors seen on any earlier day were then excluded only from the later day. This removed 365 tuning rows and 762 check rows. Independent QA reproduced the final counts and score matrices, and a conflicting future duplicate left the fit and tuning partitions unchanged. The initial retrospective decontamination allowed future data to influence fit population. It was superseded by the forward-only rerun.

Logistic regression, LightGBM and an MLP were fit on the same three features, alongside a fresh 75/25 LightGBM/MLP probability blend. Scaling and base estimators use fit only. Sigmoid calibration and thresholds use tune only. The budget policy targets at most 50 false alerts per 10,000 normal tuning rows. The recall policy targets at least 90% shared DoS recall in tuning. Ties can make exact recall matching impossible, so the table records achieved tuning rates. The MLP reached its 80-iteration cap without converging. CPU p95 includes preprocessing and calibration on 100 single-row evaluations.

| Model | Tune policy | Tune false-alert rate · recall | Check false alerts · per 10,000 normal | Check DoS precision · recall | Check macro F1 | CPU p95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Logistic | Budget | 0.489% · 65.75% | 2405 · 9701.49 | 2383/4788 · 2383/4617 | 26.88% | 1.33 ms |
| Logistic | Recall | 1.417% · 97.50% | 2406 · 9705.53 | 3455/5861 · 3455/4617 | 34.94% | 1.33 ms |
| LightGBM | Budget | 0.147% · 0.06% | 4 · 16.14 | 0/4 · 0/4617 | 25.86% | 1.95 ms |
| LightGBM | Recall | 3.177% · 97.82% | 61 · 246.07 | 4373/4434 · 4373/4617 | 95.35% | 1.95 ms |
| MLP | Budget | 0.000% · 0.00% | 0 · 0.00 | 0/0 · 0/4617 | 25.89% | 0.91 ms |
| MLP | Recall | 3.275% · 98.28% | 2099 · 8467.12 | 4617/6716 · 4617/4617 | 54.03% | 0.91 ms |
| 75% LightGBM + 25% MLP | Budget | 0.000% · 0.00% | 0 · 0.00 | 0/0 · 0/4617 | 25.89% | 1.86 ms |
| 75% LightGBM + 25% MLP | Recall | 2.664% · 97.47% | 52 · 209.76 | 4373/4425 · 4373/4617 | 95.49% | 1.86 ms |

At the recall-tuned operating point, the blend reduced false alerts from 61 to 52 compared with LightGBM and detected the same 4,373 of 4,617 attacks. Both detected 4,373/4,373 HOIC rows and missed all 244 LOIC-UDP rows. The blend still produced 209.76 false alerts per 10,000 normal rows. The budget-tuned LightGBM, MLP and blend detected no attacks on the later day. The logistic baseline detected 2,383 attacks with 2,405 false alerts. Raw counts, confusion matrices, normal and DoS precision/recall and per-native-label detection rates are in the [metrics file](20261129-013-cic2018-modern-metrics.json). The binary track supplies subtype recall through the DoS prediction and has no subtype precision estimator.

The fitting capture has GoldenEye while the check capture has HOIC and LOIC-UDP. Capture-day and attack-subtype shift are confounded. The sample includes no R2L or U2R labels and covers three closed-flow fields, so the bundled 41-feature classifier, frozen candidate and historical XGBoost/ResNet blend were outside this track. Their results remain in the [historical comparison](20261129-011-neural-and-blend.md). The new modern blend supplies no production upgrade evidence.

## Remaining datasets and release gates

- CIC-IDS2017 and CIC-DDoS2019 publisher downloads showed server errors and requested personal information through a form. Obtain an authorized export with its capture IDs and exact field definitions. The York CIC-IDS2017 re-extraction uses a different extractor and requires a dataset request. [CIC-IDS2017 portal](https://cicresearch.ca/CICDataset/CIC-IDS-2017/) · [CIC-DDoS2019 portal](https://cicresearch.ca//CICDataset/CICDDoS2019/) · [York re-extraction](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/intrusion-detection-dataset-bccc-cic-ids2017/)
- UNSW-NB15 and TON_IoT publisher shares redirected to institutional sign-in. Both need authorized feature exports and capture/session metadata. UNSW-NB15 uses Argus/Bro and TON_IoT network uses Zeek, so shared fields still need extraction-parity evidence. [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) · [TON_IoT](https://research.unsw.edu.au/projects/toniot-datasets)
- Pooled and held-source transfer comparisons need a second compatible source. The CIC sample has repeated seconds, irregular positive gaps, byte-range omissions and no stable entity identifier. FFT/no-FFT, CNN-LSTM and CNN-BiLSTM await aligned contiguous windows with persistent entities and a documented regular cadence.
- Model acceptance remains blocked by an untouched representative labeled holdout with the 41 required features and approved limits. Deployment acceptance remains blocked by the absent Docker engine and authorized staging endpoint. The prior 21 regression tests, two MCP tests and Chrome advisory evidence carry forward; current changes are offline only.

## Commands and QA

```powershell
$p = '.\.training-venv\Scripts\python.exe'
& $p -X utf8 -B src/soc_modern_sample.py --output-dir .training-data/cic2018-development-v1
& $p -X utf8 -B src/soc_modern_compare.py --manifest .training-data/cic2018-development-v1/manifest.json --output reports/updates/20261129-013-cic2018-modern-metrics.json
$q = '.\.soc-venv\Scripts\python.exe'
& $q -X utf8 -B -m unittest discover -s tests -p test_modern_compare.py -v
& $q -X utf8 -B -m unittest discover -s tests -p test_dataset_adapters.py -v
& $q -X utf8 -B tests/model_evaluator_smoke.py
Get-Command docker,podman -ErrorAction SilentlyContinue
```

All five affected contract cases and the frozen evaluator smoke passed. Independent QA reproduced all eight recorded operating points apart from timing and reconciled metric arithmetic against the matrices. Reproduction outputs require unused output paths. This update has no serving or storage migration.