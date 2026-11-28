"""Freeze and compare Sentinel SOC models without modifying the serving model."""
import argparse
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import platform
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from soc_model_review import (
    CATEGORICAL_COLS, EXPECTED, FAMILIES, FEATURE_ORDER, LABELS, ROOT,
    candidate, clean_training, digest, load, metrics, predict_scores,
)

LOCKED = (
    "src/soc_acceptance.py", "src/soc_model_review.py", "src/soc_benchmark.py",
    "src/preprocess.py", "src/soc.py", "src/deploy.py",
    "models/soc_model_review.json", "models/feature_order.json",
    "models/preprocessing_config.json", "models/threat_detector_rf.pkl",
    "models/label_encoder_flag.pkl", "models/label_encoder_protocol.pkl",
    "models/label_encoder_service.pkl", "data/feature_mappings.json",
    "data/KDDTrain+.txt", "data/KDDTest+.txt",
)
PACKAGES = ("numpy", "pandas", "joblib", "scipy", "scikit-learn", "lightgbm", "xgboost")


def runtime():
    packages = {}
    for name in PACKAGES:
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            # Some environments include XGBoost for legacy training only.
            packages[name] = None
    return {"python": platform.python_version(), "platform": platform.system(), "packages": packages}


def freeze(directory):
    evidence = json.loads((ROOT / "models/soc_model_review.json").read_text(encoding="utf-8"))
    if evidence["training_sha256"] != EXPECTED["KDDTrain+.txt"] or evidence["scikit_learn"] != version("scikit-learn"):
        raise ValueError("Use the recorded training data and scikit-learn version.")
    selection = evidence["selected_for_further_validation"]
    data = clean_training(load("KDDTrain+.txt"))
    development, _ = train_test_split(data, test_size=0.20, random_state=42, stratify=data["label"])
    fit, _ = train_test_split(development, test_size=0.25, random_state=91, stratify=development["label"])
    model = candidate(FAMILIES[selection["family"]], "balanced").fit(fit[FEATURE_ORDER], fit["label"])
    directory.mkdir()
    artifact = directory / "candidate.joblib"
    joblib.dump(model, artifact, compress=3)
    manifest = {
        "scope": "offline acceptance only",
        "candidate_sha256": digest(artifact),
        "selection": selection,
        "runtime": runtime(),
        "inputs_sha256": {name: digest(ROOT / name) for name in LOCKED},
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def load_frozen(path, manifest_sha256):
    if digest(path) != manifest_sha256:
        raise ValueError("Freeze manifest hash differs from the approved plan.")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest["runtime"] != runtime():
        raise ValueError("Evaluator package or Python versions differ from the freeze.")
    if manifest["inputs_sha256"] != {name: digest(ROOT / name) for name in LOCKED}:
        raise ValueError("Frozen evaluator, baseline, or inputs have changed.")
    artifact = path.with_name("candidate.joblib")
    if digest(artifact) != manifest["candidate_sha256"]:
        raise ValueError("Frozen model artifact has changed.")
    return joblib.load(artifact), manifest["selection"]["thresholds"]


def wilson(success, total):
    if not total:
        return None
    estimate = success / total
    factor = 1.959963984540054**2
    center = (estimate + factor / (2 * total)) / (1 + factor / total)
    radius = np.sqrt(factor * (estimate * (1 - estimate) + factor / (4 * total)) / total) / (1 + factor / total)
    return [max(0.0, float(center - radius)), min(1.0, float(center + radius))]


def summarize(frame, predicted, times):
    result = metrics(frame["label"], predicted)
    matrix = np.array(result["confusion_matrix"])
    result["row_level_wilson_95"] = {
        label: {"precision": wilson(matrix[i, i], matrix[:, i].sum()),
                "recall": wilson(matrix[i, i], matrix[i, :].sum())}
        for i, label in enumerate(LABELS)
    }
    result["false_positive_rate_wilson_95"] = wilson(matrix[0, 1:].sum(), matrix[0].sum())
    result["single_row_latency_ms"] = {
        "samples": len(times), "mean": float(np.mean(times)), "p95": float(np.quantile(times, 0.95)),
    }
    return result


def paired_results(frame, model, thresholds):
    from deploy import _build_feature_array, _ENCODER_LOOKUPS, model as baseline

    features = frame[FEATURE_ORDER]
    for name in CATEGORICAL_COLS:
        normalized = features[name].str.upper() if name == "flag" else features[name].str.lower()
        if not set(normalized).issubset(_ENCODER_LOOKUPS[name]):
            raise ValueError(f"Unsupported baseline category in {name}.")
    records = features.to_dict("records")
    encoded = pd.DataFrame([_build_feature_array(row) for row in records], columns=FEATURE_ORDER)
    baseline_labels = baseline.predict(encoded)
    candidate_labels = predict_scores(model.predict_proba(features), model.classes_, thresholds)
    if not set(baseline_labels).issubset(LABELS) or not set(candidate_labels).issubset(LABELS):
        raise ValueError("Unexpected model label.")
    baseline_times, candidate_times = [], []
    for index in np.linspace(0, len(frame) - 1, num=min(500, len(frame)), dtype=int):
        start = perf_counter()
        row = pd.DataFrame([_build_feature_array(records[index])], columns=FEATURE_ORDER)
        baseline.predict(row)
        baseline_times.append((perf_counter() - start) * 1000)
        start = perf_counter()
        predict_scores(model.predict_proba(features.iloc[[index]]), model.classes_, thresholds)
        candidate_times.append((perf_counter() - start) * 1000)
    return summarize(frame, candidate_labels, candidate_times), summarize(frame, baseline_labels, baseline_times)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze", type=Path, required=True)
    freeze(parser.parse_args().freeze)