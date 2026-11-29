# Sentinel SOC — LOIC-UDP diagnosis and false-alert stress

**2026-11-29 · 67% verified (4 of 6 gates). Hold production release.** The offline trace reproduced all 244 LOIC-UDP misses from the recall-tuned LightGBM and blend. A separate February 22 capture confirmed the blend lowered false alerts relative to LightGBM at their recall-tuned cutoffs, while both exceeded the total provisional budget. The bundled classifier and freeze manifest matched their recorded SHA-256 values. The sealed production holdout was left unopened.

## Trace of the 244 misses

| Capture | Role | LOIC-UDP in source sample | LOIC-UDP scored |
| --- | --- | ---: | ---: |
| 2018-02-15 | Fit | 0 | 0 |
| 2018-02-16 | Tune and calibrate | 0 | 0 |
| 2018-02-21 | Retrospective diagnosis | 244 | 244 |

The new offline trace refetched and SHA-256-verified the 36 original published ranges, recovered the recorded protocol codes, and regenerated the original six-column projection with SHA-256 `ff33693f8e5837ab6cad8d6b3184b746f188b6c85d5188daac48248b2752f9cd`. The source label `DDOS attack-LOIC-UDP` mapped to the shared `DoS` class, and every row survived validation and split exclusions. Source protocol was code 17 in all 244 rows. The original extractor could code some ICMP flows as UDP, so these are publisher-coded counts. [Official dataset and capture schedule](https://www.unb.ca/cic/datasets/ids-2018.html) · [Independent relabeling findings](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html)

All 244 records had finite measured duration and packet counts. Duration was 119.269111–119.999991 seconds, forward count was 75,657–309,629, and every reverse count was zero. All 244 exceeded the maximum fit forward count of 887 and the maximum tuning count of 207. Only GoldenEye supplied positive fit examples. The pipeline converted microseconds to seconds, took `log1p`, and applied fit-only scaling. No feature imputation or clipping occurred. Protocol was recovered for diagnosis and subgroup counts, and played no role in fitting or scoring.

LightGBM assigned every LOIC row the same raw DoS probability of 0.000285053 and calibrated score of 0.001036680. The blend assigned all 244 a raw probability of 0.000213790 and a calibrated score of 0.274972763. Neither hit its recall-tuned cutoff of 0.957069035 and 0.958982047, respectively. Budget tuning used cutoff 0.957076279 on LightGBM and selected an all-off policy for the blend. Both predicted Normal on all 244 at both cutoffs. Their raw probabilities needed no log-odds clipping. The logistic and MLP comparators reached 244/244 at one operating point each, with large false-alert rates. Their extremely small raw probabilities hit the calibration log-odds guard on all 244 rows, so those scores provide weak evidence about ranking within this subgroup.

The evidence shows a missing training subtype, a large feature-support shift, and uniform low model scores. It cannot separate the contribution of protocol, subtype and capture day. The comparison is offline and its DoS scores never enter the runtime rare-attack advisory thresholds. This analysis adds reproducible scoring visibility and a separate workload check. A detector fix needs a compatible LOIC-positive check capture independent of development and the inspected February 21 capture.

## False-alert comparison

Both cutoffs were selected using February 16 only. The engineering budget is 50 false alerts per 10,000 normal rows. The retrospective February 21 check includes 2,479 normal rows, of which 385 are explicitly source-coded UDP. The February 22 official sample adds a separate benign stress check with 5,918 normal rows, including 1,560 coded UDP. It excluded 2,234 rows matching any earlier three-feature vector, then applied within-capture duplicate and label filtering. A vector linked to both protocol 6 and 17 remained in the overall normal denominator and was excluded from the UDP-only denominator. The 213 publisher-labeled web attack rows are outside this benign stress endpoint. The full source provenance, sampled-byte checksums and native confusion counts are in the [aggregate metrics](20261129-014-loic-udp-metrics.json).

| Model and tuning target | Feb 21 all normal alerts / 10k | Feb 21 UDP alerts / 10k | Feb 22 all normal alerts / 10k | Feb 22 UDP alerts / 10k | LOIC detected | HOIC detected |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LightGBM, budget | 4 / 16.14 | 0 / 0.00 | 215 / 363.30 | 1 / 6.41 | 0/244 | 0/4,373 |
| Blend, budget | 0 / 0.00 | 0 / 0.00 | 0 / 0.00 | 0 / 0.00 | 0/244 | 0/4,373 |
| LightGBM, recall | 61 / 246.07 | 6 / 155.84 | 5,147 / 8,697.19 | 1,283 / 8,224.36 | 0/244 | 4,373/4,373 |
| Blend, recall | 52 / 209.76 | 3 / 77.92 | 3,251 / 5,493.41 | 4 / 25.64 | 0/244 | 4,373/4,373 |
| Logistic, budget | 2,405 / 9,701.49 | 371 / 9,636.36 | 704 / 1,189.59 | 266 / 1,705.13 | 244/244 | 2,139/4,373 |
| MLP, recall | 2,099 / 8,467.12 | 8 / 207.79 | 4,823 / 8,149.71 | 1,273 / 8,160.26 | 244/244 | 4,373/4,373 |

The recall-tuned blend retains the best measured HOIC tradeoff at equal recall with LightGBM. Its overall false-alert rate on both days exceeds budget despite its much lower UDP false-alert rate on February 22. Only the all-off policies pass the budget on both check captures, with zero detection. Subtype precision is undefined because none of these models emits a LOIC label. Binary DoS precision at the recall-tuned points was 4,373/4,434 for LightGBM and 4,373/4,425 for the blend. No candidate that detected LOIC met the provisional budget.

## Compatibility and open gates

- The four official CIC-IDS2018 samples share the same field definitions and extractor. Their day assignments match their parsed observation dates. The tabular projection has a source-local second timestamp, irregular gaps and omissions from sampling. It lacks stable per-flow entity IDs. Temporal models require stable pseudonymous endpoint/entity IDs and direction, UTC timestamps, capture/session boundaries, complete ordered intervals or an explicit gap indicator, and a declared cadence and measurement/aggregation policy.
- The research team's corrected archive has February 20 and February 21 members. The archive is 10,426,851,729 bytes, with those two members totaling 2,109,792,912 compressed bytes. The original February 20 mislabeled LOIC-UDP as LOIC-HTTP. The corrected February 21 reuses the diagnostic day's raw capture, and the corrected extractor changes flow boundaries and protocol handling. Obtain a versioned, corrected February 20 export plus corrected development captures in the same measurement schema, with benign UDP and native/attempted label policy. Verify raw-capture and entity/flow overlap before a separate positive check. Preserve capture IDs and exclude timestamp, endpoint identity and labeling-derived metadata from model inputs. The archive's listing and ZIP metadata were verified. [Corrected archive](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) · [Extractor changes](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html) · [Attempted-label policy](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)
- No second compatible modern dataset was found in the local inventory. The existing access and extractor-equivalence gaps for CIC-IDS2017, CIC-DDoS2019, UNSW-NB15 and TON_IoT remain documented. Pooling and temporal benchmarks stay pending. [Dataset availability](20261129-013-modern-telemetry-comparison.md#remaining-datasets-and-release-gates)
- Model acceptance needs the untouched operational 41-feature labeled holdout and approved limits. Deployment acceptance needs a usable Linux Docker engine and an authorized staging target. Docker and Podman commands were absent, WSL reported it was not installed, and no staging target was identified. [Model acceptance](../../docs/MODEL_ACCEPTANCE.md) · [Deployment acceptance](../../docs/DEPLOYMENT_ACCEPTANCE.md)

## Reproduction and QA

```powershell
.\.training-venv\Scripts\python.exe -X utf8 -B src/soc_loic_diagnostics.py --manifest .training-data/cic2018-development-v1/manifest.json --output reports/updates/20261129-014-loic-udp-metrics.json
$p = '.\.soc-venv\Scripts\python.exe'
& $p -X utf8 -B -m unittest discover -s tests -v
& $p -X utf8 -B tests/model_evaluator_smoke.py
& $p -X utf8 -B tests/smoke_mcp.py
& $p -m pip check
Get-Command docker,podman -ErrorAction SilentlyContinue
curl.exe -sSI "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CSECICIDS2018_improved.zip"
wsl.exe --list --quiet
Get-ChildItem Env: | Where-Object Name -Match 'STAGING|DOCKER_HOST' | Select-Object -ExpandProperty Name
Get-FileHash -Algorithm SHA256 models/threat_detector_rf.pkl,models/soc_acceptance_v1/manifest.json
```

Use an unused output path for a rerun. All 24 regression tests, the frozen evaluator smoke, both MCP checks, and dependency consistency passed. The MLP reached its iteration limit, matching the original benchmark. Chrome desktop/mobile evidence carries forward from the advisory update since this change affects only offline analysis. Independent QA reconciled all eight 013 matrices and native totals, verified the capture splits had zero shared exact feature vectors, and inspected corrected archive metadata. Independent QA also reconciled all eight new score traces and false-alert denominators against the raw metrics, verified the original operating-point results exactly, and checked protocol attribution and exclusion of the separate benign capture from training and tuning.
