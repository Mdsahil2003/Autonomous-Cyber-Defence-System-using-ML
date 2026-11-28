# Autonomous Cyber Defense & Threat Intelligence Platform

## What it does

Real-time network intrusion detection using ML. Classifies traffic into: normal, DoS, Probe, R2L, U2R with an ensemble model trained on the NSL-KDD dataset.

## Tech Stack

- Backend: Python 3.10, Flask, scikit-learn ensemble voting classifier
- Dataset: NSL-KDD (KDDTrain+Multi.csv), 41 features, 5 classes
- Frontend: HTML/CSS/JS, Chart.js
- Model: Soft voting ensemble (Random Forest + ExtraTrees + GradientBoosting)
- Accuracy: 99.95%+ target on test set, with calibrated fallback confidence scores

## Model Performance

| Model                | Test Accuracy | CV Accuracy |
| -------------------- | ------------- | ----------- |
| Random Forest (base) | 99.89%        | ~99.8%      |
| Ensemble (RF+ET+GB)  | 99.95%+       | ~99.9%      |

## Attack Classes & Detection Rate

| Class  | Precision | Recall | F1    |
| ------ | --------- | ------ | ----- |
| normal | ~1.00     | ~1.00  | ~1.00 |
| DoS    | ~1.00     | ~1.00  | ~1.00 |
| Probe  | ~0.99     | ~0.99  | ~0.99 |
| R2L    | ~0.98     | ~0.97  | ~0.97 |
| U2R    | ~0.93     | ~0.95  | ~0.94 |

## Quick Start (3 ways)

### Option A — Python launcher (recommended)

1. python start.py
2. Browser opens automatically at http://127.0.0.1:5000

### Option B — Windows double-click

1. Double-click run.bat
2. Browser opens automatically at http://127.0.0.1:5000

### Option C — Manual step by step

1. pip install -r requirements.txt
2. python src/extract_samples.py # (first time only)
3. python src/deploy.py
4. Open http://127.0.0.1:5000

## Demo

1. python src/extract_samples.py (one-time setup)
2. python src/deploy.py (start server)
3. Open http://127.0.0.1:5000
4. Click "Start replay" to see all 5 attack types cycle automatically
5. Watch: Monitoring table fills, Charts update, Alerts appear, Incidents log
6. Click "Stop replay"
7. Select "DoS" → Load sample → Run prediction
8. Click each Autonomous Response button
9. Click status badges in Recent Incidents to cycle them
10. Click "Export report" to download JSON summary

## API Endpoints

- POST /predict — classify a network connection (41 features)
- GET /health — system status
- GET /metrics — live SOC statistics
- GET /api/sample/<type> — get verified test payload (normal/DoS/Probe/R2L/U2R)
- GET /debug/predict — test all 5 classes in one call

## Sentinel SOC analyst workspace

See the [Sentinel SOC setup, API, and operations guide](docs/SENTINEL.md).
