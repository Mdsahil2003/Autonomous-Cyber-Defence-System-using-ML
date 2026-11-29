# Sentinel SOC — LOIC-UDP capture intake and range advisory

**2026-11-29 · 67% verified (4 of 6 gates). Hold production release.** The bundled classifier stays active. Independent LOIC-UDP precision and recall remain unverified. This update adds an offline low-confidence advisory to the modern three-feature comparison and measures its review workload on the existing captures. [Prior diagnosis and attack-score evidence](20261129-014-loic-udp-diagnostics.md)

## Capture evidence

- The official CSE-CIC-IDS2018 schedule identifies February 20 and 21 as the two LOIC-UDP capture days. In the original February 20 CSV, LOIC-UDP was labeled LOIC-HTTP. The corrected February 21 export derives from the same raw capture as the inspected observations, so it cannot serve as an independent check. [Official schedule and data terms](https://www.unb.ca/cic/datasets/ids-2018.html) · [Corrected labels](https://intrusion-detection.distrinet-research.be/CNS2022/CSECICIDS2018.html)
- Independent QA verified the headers of both corrected ZIP members through exact byte ranges under ETag `"26d7d2191-5f86fb8b66b7b"`. Both have 91 columns with identical header SHA-256 `a017ea73c5e7ea4e1aaa288447d1bbb6bdeae81ee753eeabfb43de4aa41e58ee` (excluding line terminator). February 20 member CRC32 is `e0a48bbb`, and February 21 is `d485a089`. The headers include Protocol, Timestamp, Flow Duration, both directional packet counts, Label and Attempted Category. The corrected extractor changes boundaries, protocol handling and timestamp semantics. Matching header names or duration units alone cannot establish measurement parity with the current blend. [Corrected archive](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) · [Extractor changes](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html)
- UQ NetFlow and LycoS-Unicas reprocess the same CSE-CIC-IDS2018 packet captures with different extractors. UQ aggregates labels into DDoS. LycoS-Unicas publishes a LOIC-UDP label count, but the count alone establishes neither capture separation nor equivalent flow measurements. York's derivative uses NTLFlowLyzer and removes problematic UDP-based attacks. CICDDoS2019 publishes UDP and UDP-Lag labels, which cannot stand in for LOIC-UDP. No compatible independent LOIC-positive export was found in the workspace or verified across these sources. [UQ](https://www.cyber.uq.edu.au/node/824) · [LycoS-Unicas](https://github.com/MarcoCantone/LycoS-Unicas-IDS2018) · [York](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/large-scale-intrusion-detection-dataset-bccc-cse-cic-ids2018/) · [CICDDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html)

The missing input is independently collected and labeled LOIC-UDP in development and separate validation captures, plus labeled benign UDP, other normal traffic and other attack families in both scopes. Supply a versioned export and checksum, capture/session and stable pseudonymous flow/entity IDs, UTC timestamps, protocol, source capture hashes, documented native and attempted-label definitions, and unmodified duration and directional packet counts. Provide extractor version/settings, flow termination and direction rules and units. Use the same verified measurement semantics in both scopes. A corrected February 20 export could be evaluated in a corrected-schema track if suitable non-overlapping development captures and clean normal controls are secured. Keep the 244 inspected observations diagnostic. Exclude exact duplicates and check capture/entity overlap before fitting or scoring. No LOIC-trained candidate was promoted or scored for independent recall. Binary DoS models do not emit subtype predictions, so LOIC-specific precision is undefined for the existing blend.

## Advisory workload

The three bounds come solely from the 6,714 eligible February 15 fitting flows. Inclusive boundaries preserve edge values. Each eligible flow receives one advisory when one or more features exceed its bounds. The evidence names the features and includes the untransformed observations in the three-field measurement units. The local JSONL export omits labels and endpoint identifiers. Calibration thresholds and attack scores are unaffected. The advisory is an offline evidence annotation and creates no live ticket or review queue item.

| Capture slice | Advisory observations | Per 10,000 observations |
| --- | ---: | ---: |
| Feb 21 benign | 0/2,479 | 0.00 |
| Feb 21 benign source-coded UDP | 0/385 | 0.00 |
| Feb 21 known HOIC | 0/4,373 | 0.00 |
| Feb 21 diagnostic LOIC-UDP | 244/244 | 10,000.00 |
| Feb 22 benign | 4/5,918 | 6.76 |
| Feb 22 benign source-coded UDP | 0/1,560 | 0.00 |

Of the four flags on the separate benign capture, two overlap existing recall-tuned blend alerts and two are advisory-only. At the budget-tuned blend setting, all four are advisory-only. Counting one evidence record per observation prevents a second review solely because several features cross their bounds. The 244 diagnostic flags represent a confidence limitation. They do not establish attack recall. At the existing recall-tuned point, the blend still yields 3,251/5,918 overall false alerts (5,493.41 per 10,000) and 4/1,560 benign UDP false alerts on February 22. HOIC recall stays 4,373/4,373 on February 21. [Aggregate evidence and exact denominators](20261129-015-range-advisory-metrics.json)

## Verification

```powershell
.\.training-venv\Scripts\python.exe -X utf8 -B src/soc_loic_diagnostics.py --manifest .training-data/cic2018-development-v1/manifest.json --output reports/updates/20261129-015-range-advisory-metrics.json
.\.training-venv\Scripts\python.exe -X utf8 -B src/soc_loic_diagnostics.py --manifest .training-data/cic2018-development-v1/manifest.json --output .training-data/015-advisory-rerun.json --evidence-output .training-data/015-range-evidence.jsonl
$p = '.\.soc-venv\Scripts\python.exe'
& $p -X utf8 -B -m unittest discover -s tests -p test_modern_compare.py -v
& $p -X utf8 -B -m unittest discover -s tests -p test_dataset_adapters.py -v
Get-Command docker,podman -ErrorAction SilentlyContinue
Get-ChildItem Env: | Where-Object Name -Match 'STAGING|DOCKER_HOST' | Select-Object -ExpandProperty Name
```

Reproduction uses unused output paths. Six affected tests passed, including inclusive bounds, raw evidence, multiple-feature deduplication and overlap with an attack alert. Independent QA recomputed the fit bounds and advisory totals, reconciled all eight scoring policies with report 014, and confirmed the original probabilities, thresholds and alert counts. A separate CLI rerun reproduced the aggregate exactly and exported 248 unique evidence records, 244 for February 21 and four for February 22. The model regression, API, MCP and Chrome evidence from the preceding updates carries forward for this offline change. Production model acceptance still needs the sealed compatible 41-feature holdout and approved operating limits. Docker and authorized staging remain separate deployment prerequisites and were unavailable.
