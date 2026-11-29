"""Blend aligned development probabilities from independently trained models."""
import argparse
import json
from pathlib import Path

import numpy as np
from scipy.optimize import minimize_scalar
from sklearn.metrics import log_loss

from soc_benchmark import LABELS, load
from soc_development_compare import slices
from soc_model_review import digest, metrics, predict_scores
from soc_tabular_baselines import probabilities, select_thresholds


def checked_scores(path, partitions):
    with np.load(path, allow_pickle=False) as data:
        if not np.array_equal(data["labels"], LABELS):
            raise ValueError("Input probability class ordering differs.")
        result = {"model": str(data["model"]), "sha256": digest(path)}
        for key, partition in (("tune", "threshold_tuning"), ("check", "development_check")):
            rows = partitions[partition].index.to_numpy()
            scores = data[key + "_scores"]
            if not np.array_equal(rows, data[key + "_rows"]) or scores.shape != (len(rows), len(LABELS)):
                raise ValueError(f"Input probability rows differ on {key}.")
            if not np.isfinite(scores).all() or (scores < 0).any() or not np.allclose(scores.sum(axis=1), 1, atol=1e-5):
                raise ValueError(f"Invalid probability values on {key}.")
            result[key] = scores
    return result


def compare(boosted_path, neural_path):
    partitions = slices(load("KDDTrain+.txt"))
    boosted = checked_scores(boosted_path, partitions)
    neural = checked_scores(neural_path, partitions)
    tune = partitions["threshold_tuning"]["label"]
    check = partitions["development_check"]["label"]
    tune_target = np.array([LABELS.index(label) for label in tune])
    check_target = np.array([LABELS.index(label) for label in check])
    label_indices = np.arange(len(LABELS))
    results = {}
    best = None
    for boosted_share in (0.0, .25, .5, .75, 1.0):
        tune_input = boosted_share * boosted["tune"] + (1 - boosted_share) * neural["tune"]
        temperature = float(minimize_scalar(
            lambda value: log_loss(tune_target, probabilities(tune_input, value), labels=label_indices),
            bounds=(.25, 4), method="bounded",
        ).x)
        chosen = select_thresholds(probabilities(tune_input, temperature), tune)
        if not chosen:
            results[str(boosted_share)] = {"status": "tuning false-alert budget exceeded"}
            continue
        check_input = boosted_share * boosted["check"] + (1 - boosted_share) * neural["check"]
        check_scores = probabilities(check_input, temperature)
        summary = metrics(check, predict_scores(check_scores, LABELS, chosen[1]))
        summary["false_alerts_per_10000_normal"] = 10000 * summary["false_positive_rate"]
        summary["calibrated_log_loss"] = log_loss(check_target, check_scores, labels=label_indices)
        summary["temperature"] = temperature
        summary["thresholds"] = chosen[1]
        results[str(boosted_share)] = summary
        if best is None or chosen[0] > best[0]:
            best = (chosen[0], boosted_share)
    return {
        "scope": "historical development score replay",
        "boosted": {key: boosted[key] for key in ("model", "sha256")},
        "neural": {key: neural[key] for key in ("model", "sha256")},
        "shares_selected_on_tuning_partition": best[1] if best else None,
        "development_check_by_boosted_share": results,
        "combined_live_inference_latency": "unmeasured; replay consumes precomputed scores",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boosted", type=Path, required=True)
    parser.add_argument("--neural", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path.")
    summary = compare(args.boosted, args.neural)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2, allow_nan=False)
        stream.write("\n")