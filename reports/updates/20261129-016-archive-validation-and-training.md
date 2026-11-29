# Sentinel SOC — archive validation and capture-separated model comparison

**2026-11-29 · 67% verified (4 of 6 gates). Hold production release.** The bundled classifier remains active and the sealed production holdout stays unopened.

## Inventory and provenance

Ten CSVs and zero Excel files were present under `archive/`. The complete scan read 6,886,649,507 bytes and 16,233,002 data lines. It recorded SHA-256, every column, capture dates and time bounds, native label and protocol counts, malformed rows, missing and nonfinite cells, and repeated rows for each file. Duplicate counts use byte-identical rows after line-ending removal, represented by 128-bit BLAKE2b. Detection of malformed rows covers CSV width or syntax, repeated headers, timestamp shape, and validity of the three selected flow measures and protocol. Source timestamps lack a declared timezone. [Per-file hashes and complete audit](20261129-016-archive-inventory.json)

| Archive CSV | Data lines | Benign coded UDP | Native positive labels and counts | Repeated rows |
| --- | ---: | ---: | --- | ---: |
| 02-14-2018 | 1,048,575 | 207,384 | FTP brute force 193,360, SSH brute force 187,589 | 225,628 |
| 02-15-2018 | 1,048,575 | 345,524 | GoldenEye 41,508, Slowloris 10,990 | 2,421 |
| 02-16-2018 | 1,048,575 | 15 | SlowHTTPTest 139,890, Hulk 461,912 | 147,586 |
| 02-20-2018 | 7,948,748 | 2,508,175 | LOIC-HTTP 576,191 as published, capture quarantined | 2 |
| 02-21-2018 | 1,048,575 | 1,921 | LOIC-UDP 1,730, HOIC 686,012 | 17,557 |
| 02-22-2018 | 1,048,575 | 305,980 | Web brute force 249, XSS 79, SQL injection 34 | 3,278 |
| 02-23-2018 | 1,048,575 | 292,268 | Web brute force 362, XSS 151, SQL injection 53 | 2,614 |
| 02-28-2018 | 613,104 | 191,705 | Infiltration 68,871 | 6,089 |
| 03-01-2018 | 331,125 | 84,602 | Infiltration 93,063 | 73 |
| 03-02-2018 | 1,048,575 | 202,701 | Bot 286,191 | 5,459 |

Total exclusions flagged at intake were 59 repeated headers and 14 invalid selected inputs with anomalous 1970 dates. The scan found 410,707 repeated rows, 59,721 missing rate cells and 131,799 infinite rate cells. Flow Bytes/s and Flow Packets/s were outside the feature contract. Benign publisher-coded UDP totaled 4,140,275. The protocol count follows the publisher's coding, which is subject to the original extractor's documented ICMP/UDP issue. The archive has no R2L or U2R labels. [Protocol and label corrections](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html)

Independent QA matched all ten local lengths and the first, middle and last 4,096 bytes of each official AWS object, under the corresponding ETag. The local SHA-256 values cover all bytes. The AWS comparison verifies sampled bytes. Nine files have the same 80-column schema. The February 20 export adds Flow ID, source and destination IP and source port. All ten use the existing CIC adapter's closed-flow duration in microseconds, converted to seconds, and the measured forward and reverse packet counts. Explicit native labels were kept for evaluation, the benchmark models emit a binary Normal/Attack output. Time, capture, row fingerprints, protocol, endpoint identifiers and ports were excluded from model inputs. [Original export and terms](https://www.unb.ca/cic/datasets/ids-2018.html) · [AWS open dataset registry](https://registry.opendata.aws/cse-cic-ids2018/)

The archive reproduced 48/48 earlier pinned ranges, all 28,406 normalized fit, tune and diagnostic sample rows, and the earlier February 22 benign/UDP counts. The 244 inspected LOIC-UDP rows are from the same February 21 capture as all 1,730 labeled positives. They and the rest of that day stay outside the check split. February 20 contains an original LOIC-HTTP/UDP labeling defect, so all its rows were quarantined. Separate LOIC-UDP precision and recall still need a compatible labeled capture with benign UDP and independent provenance. [Prior LOIC-UDP audit](20261129-014-loic-udp-diagnostics.md) · [Official label audit](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html)

## Capture split and eligibility

| Role | Whole capture days |
| --- | --- |
| Fit | February 14, 15, 21 |
| Tune and calibrate | February 16, 22, 23 |
| Check | February 28 and March 1–2 |
| Quarantined | February 20 |

The two related web days stayed together, as did the two infiltration days. Check days follow all fit and tune captures. The recorded local benchmark split was finalized before model fitting. The bounded sample retained one sixteenth of the largest labels by full-row hash and retained every eligible small-label row. Model comparison removed raw duplicates, measurement vectors already seen in earlier roles, vectors with conflicting native labels within a role, and repeats within each label. This changes prevalence and favors distinct measurements, so the metrics apply to the retained benchmark sample. UDP denominators include benign vectors coded 17 throughout their retained duplicates. Nine files lack stable entity IDs, and the exceptional February 20 file is quarantined. No FFT Transformer or CNN-BiLSTM run was eligible. [Capture schedule and available features](https://www.unb.ca/cic/datasets/ids-2018.html)

## Model comparison

The finalized sample contains 148,079 fit, 117,777 tune and 114,255 check vectors. All 1,730 labeled LOIC-UDP fit vectors survived. The tune and check sets each had zero. Removing ambiguous or repeated measurements eliminated FTP brute-force vectors from fit and SlowHTTPTest vectors from tune. Check support was 48,132 benign, including 6,856 unambiguous source-coded UDP, plus 63,519 Infiltration and 2,604 Bot. Neither check attack family appeared in fitting. [Split exclusions and per-label support](20261129-016-archive-model-metrics.json)

LightGBM, XGBoost and the 32/16 MLP share the same three features, fit-only log/standard scaling, and tune-only probability calibration and cutoffs. The prior blend recipe was refitted as 75% LightGBM and 25% MLP. Rare weighting used the square root of inverse fit native-label frequency, capped at 12 relative to the most frequent fit label. Trees used weights directly, while the pinned MLP used seeded weighted resampling. The LOIC-UDP relative fit weight was 6.34. Each row below uses the same provisional tune ceiling of 50 overall false alerts per 10,000 benign. CPU p95 covers 100 single-record scoring calls with preprocessing and calibration.

| Policy | Attack precision, raw | Attack recall, raw | Infiltration detected | Bot detected | Overall FP / 10k | Benign UDP FP | Macro F1 | CPU p95 |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| unweighted lightgbm | 70.59% (24/34) | 0.04% (24/66,123) | 24/63,519 | 0/2,604 | 10 / 2.08 | 0/6,856 | 0.2968 | 5.73 ms |
| unweighted xgboost | 72.22% (39/54) | 0.06% (39/66,123) | 39/63,519 | 0/2,604 | 15 / 3.12 | 0/6,856 | 0.2970 | 6.30 ms |
| unweighted mlp | — (0/0) | 0.00% (0/66,123) | 0/63,519 | 0/2,604 | 0 / 0.00 | 0/6,856 | 0.2964 | 5.71 ms |
| unweighted blend_75_tree | 68.85% (42/61) | 0.06% (42/66,123) | 42/63,519 | 0/2,604 | 19 / 3.95 | 0/6,856 | 0.2970 | 5.42 ms |
| rare_weighted lightgbm | 97.47% (2269/2328) | 3.43% (2269/66,123) | 135/63,519 | 2134/2,604 | 59 / 12.26 | 1/6,856 | 0.3335 | 4.58 ms |
| rare_weighted xgboost | 95.20% (317/333) | 0.48% (317/66,123) | 41/63,519 | 276/2,604 | 16 / 3.32 | 1/6,856 | 0.3017 | 4.25 ms |
| rare_weighted mlp | — (0/0) | 0.00% (0/66,123) | 0/63,519 | 0/2,604 | 0 / 0.00 | 0/6,856 | 0.2964 | 3.95 ms |
| rare_weighted blend_75_tree | 71.88% (23/32) | 0.03% (23/66,123) | 23/63,519 | 0/2,604 | 9 / 1.87 | 0/6,856 | 0.2968 | 5.53 ms |

At the shared budget, weighted LightGBM led on overall recall and macro F1. It detected 2,269/66,123 attacks, including 2,134/2,604 Bot and 135/63,519 Infiltration, with 59/48,132 overall and 1/6,856 benign UDP false alerts. The unweighted trees and blend detected no Bots at this budget. Rare weighting improved XGBoost from 39 to 317 detections and reduced the blend from 42 to 23. Both MLP variants selected all-off budget policies and reached the 80-iteration fit limit. The higher-recall tuning policies all exceeded the check budget. Full matrices, all thresholds, normal precision and recall, and all eight higher-recall policies are retained in the [model metrics](20261129-016-archive-model-metrics.json).

These are historical benchmark results for a binary attack label. Native-label figures measure generic detection within each source label. The benchmark has no independent LOIC-positive denominator and supplies no subtype precision. No production artifact was changed. Model acceptance still requires a sealed, representative, schema-compatible holdout and approved limits. Deployment acceptance still needs a usable Linux Docker engine and an authorized staging target.

## Reproduction and QA

```powershell
$p = '.\.training-venv\Scripts\python.exe'
& $p -X utf8 -B src/soc_archive_audit.py --archive archive --prior-manifest .training-data/cic2018-development-v1/manifest.json --prior-benign-metrics reports/updates/20261129-014-loic-udp-metrics.json --sample .training-data/016-archive-sample.csv --output reports/updates/20261129-016-archive-inventory.json
& $p -X utf8 -B src/soc_archive_compare.py --inventory reports/updates/20261129-016-archive-inventory.json --sample .training-data/016-archive-sample.csv --output reports/updates/20261129-016-archive-model-metrics.json
& $p -B -m pip check
$q = '.\.soc-venv\Scripts\python.exe'
& $q -X utf8 -B -m unittest discover -s tests -v
& $q -X utf8 -B tests/model_evaluator_smoke.py
& $q -X utf8 -B tests/smoke_mcp.py
& $q -m pip check
git check-ignore archive/02-21-2018.csv
git ls-files archive/
Get-FileHash -Algorithm SHA256 models/threat_detector_rf.pkl,models/soc_acceptance_v1/manifest.json
Get-Command docker,podman -ErrorAction SilentlyContinue
wsl.exe --list --quiet
Get-ChildItem Env: | Where-Object Name -Match 'STAGING|DOCKER_HOST' | Select-Object -ExpandProperty Name
```

Use unused output paths. The original scan started before the scenario grouping was finalized. The two role assignments were reconciled in the inventory before training, with the identical sampled rows and February 20 quarantine. Re-running the listed commands uses the finalized plan. Independent QA reconstructed the bounded sample partitions from their recorded SHA-256, found zero pairwise exact measurement-vector overlap, and reconciled all 16 operating points against the confusion matrices, native labels, benign UDP denominators and tuning constraints. Twenty-five local regression tests, the frozen evaluator smoke, both MCP checks and both environment dependency checks passed. The bundled classifier and frozen manifest hashes match their recorded values. The archive is ignored by Git, has no tracked files, and is outside the Docker context allowlist. Docker and Podman were unavailable, WSL was uninstalled, and no authorized staging target was identified.
