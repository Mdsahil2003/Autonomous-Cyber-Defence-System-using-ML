# Neural models, weighting and ensemble comparison

2026-11-29. **67% verified (4 of 6 gates).** Neural experiments used the same historical NSL-KDD fit, tuning and development-check partitions as the tabular baselines. Operational replacement remains pending.

## Supervised neural experiments

TabNet, feature-vector convolution, a tabular residual MLP, true Conv1D ResNet and per-feature self-attention trained for eight seeded CPU epochs. Fit-only preprocessing used one-hot categories, log-transformed numeric values and standardization. Rare classes received weighted sampling in TabNet or weighted loss in the other supervised models. One matched unweighted CNN run isolated the weight change. The threshold grid used the tuning split. When a model yielded no policy within the tuning budget, the table gives its argmax fallback. The standalone neural scores were uncalibrated.

| Model | R2L precision · recall | U2R precision · recall | Check false alerts / 10,000 | Macro F1 | Check CPU p95 | Training | Historical false alerts / 10,000 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| TabNet | 194/261 · 194/199 | 8/18 · 8/10 | 70.54 | 87.91% | 10.36 ms | 53.30 s | 286.28 |
| 1D CNN (weighted) | 178/338 · 178/199 | 7/56 · 7/10 | 178.21 | 76.90% | 7.28 ms | 43.68 s | 732.88 |
| Tabular residual MLP | 187/223 · 187/199 | 10/29 · 10/10 | 43.81 | 87.74% | 6.20 ms | 12.65 s | 260.25 |
| Feature self-attention | 175/232 · 175/199 | 10/47 · 10/10 | 80.20 | 82.94% | 18.49 ms | 113.20 s | 737.04 |
| Conv1D ResNet | 172/294 · 172/199 | 7/51 · 7/10 | 164.85 | 77.60% | 109.94 ms | 81.85 s | 274.83 |
| 1D CNN (unweighted) | 158/174 · 158/199 | 5/20 · 5/10 | 54.95 | 83.07% | 6.26 ms | 73.82 s | 734.96 |

The development check contains 199 R2L, 10 U2R and 13,467 normal rows. The historical stress set excluded 664 exact development matches and retains 21,880 rows. Comparing argmax at the same configuration, weighting moved CNN R2L recall from 158 to 178 and U2R recall from four to seven, with more false alerts on normal records. Every supervised neural model exceeded the provisional alert budget on historical stress. The common profiled training process peaked at 960.4 MiB cumulative working set. The separate Conv1D run reached at least 890.7 MiB by process sampling. Timing is descriptive on a shared Windows CPU host.

The normal-only autoencoder measured binary anomalies. On the development check it flagged 62 normal records, 12 R2L and seven U2R. Historical stress had a 0.271% normal false-alert rate, but caught only 4.62% of R2L and 11.39% of U2R. Its fit took 37.35 seconds and check p95 was 24.33 ms. This binary detector supplies no subtype prediction.

## Combined model

The blend evaluator aligned row IDs and class order between boosted-tree and neural score files. It fit temperature calibration and thresholds only on tuning rows. Tuning selected 75% weighted XGBoost and 25% tabular ResNet. On the development check, this blend achieved 93.71% macro F1, 196/199 R2L, 10/10 U2R and 16 normal false alerts (11.88 per 10,000). The same weighted XGBoost by itself had 19 false alerts with the same rare recall. Unweighted XGBoost had 12 false alerts and the same rare recall, and the frozen candidate recovered 198 R2L with 33 false alerts. No component is promoted. The blend replays aligned scores, so live combined CPU p95 remains unmeasured.

## Reproduction and QA

```powershell
$p = '.\.training-venv\Scripts\python.exe'
& $p -m pip install --quiet torch --index-url https://download.pytorch.org/whl/cpu
& $p -m pip install --quiet pytorch-tabnet
& $p -X utf8 -B src/soc_neural_benchmark.py --output reports/updates/20261129-010-neural-benchmark-metrics.json --scores .training-data/neural-scores.npz
& $p -X utf8 -B src/soc_neural_benchmark.py --family feature_vector_resnet --epochs 8 --threads 4 --output reports/updates/20261129-010-conv1d-resnet-metrics.json --scores .training-data/conv1d-resnet-scores.npz
& $p -X utf8 -B src/soc_neural_benchmark.py --family feature_vector_cnn --unweighted --output reports/updates/20261129-010-unweighted-cnn-metrics.json
& $p -X utf8 -B src/soc_neural_benchmark.py --epochs 8 --threads 4 --output reports/updates/20261129-011-neural-profile.json
& $p -X utf8 -B src/soc_development_blend.py --boosted .training-data/boosted-scores.npz --neural .training-data/neural-scores.npz --output reports/updates/20261129-011-blend-metrics.json
& $p -m pip install --quiet --upgrade 'setuptools>=84.1'
& $p -m pip check
.\.soc-venv\Scripts\python.exe -m pip_audit --path .training-venv/Lib/site-packages --timeout 10 --progress-spinner off
Get-FileHash src/soc_neural_benchmark.py,models/soc_acceptance_v1/manifest.json
```

Independent QA validated split hashes, confusion-matrix arithmetic, all architecture smoke paths, row mismatch rejection, and exact reproduction of all five blend policies. The second profile reproduced the common supervised confusion matrices. The training audit found setuptools advisories. After upgrading to 84.2.1 it passed for covered packages. The CPU PyTorch wheel 2.15.0+cpu was skipped by the PyPI audit. The serving environment is separate and its dependency checks passed. Profile script SHA-256 is `1b0c75270939e375a2a1bb3a923596849000e46765750b0bf5d2df1cfaFa233d`.

[Profile and confusion matrices](20261129-011-neural-profile.json) · [Conv1D ResNet](20261129-010-conv1d-resnet-metrics.json) · [Unweighted CNN](20261129-010-unweighted-cnn-metrics.json) · [Blend, calibration loss and score hashes](20261129-011-blend-metrics.json)

CNN-LSTM, CNN-BiLSTM, temporal attention and the FFT Transformer/no-FFT ablation await real ordered group IDs, timestamps and comparable regularly sampled signals. The available NSL-KDD rows lack those inputs, and feature-axis convolutions use single observations. NLP requires suitable labeled text. The five modern sources still need verified local flow exports and capture-group compatibility. The sealed holdout and approved limits remain prerequisites for model acceptance.