"""Chronological CIC-IDS2018 comparison on the verified three-feature track."""
import argparse
import json
import re
from pathlib import Path
from time import perf_counter

from lightgbm import LGBMClassifier
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support, roc_curve
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from soc_multi_dataset import SHARED, clean_pool, file_hash, table_from_manifest

BUDGET = .005
RECALL_TARGET = .90


def log_odds(values):
    clipped = np.clip(values, 1e-9, 1 - 1e-9)
    return np.log(clipped / (1 - clipped)).reshape(-1, 1)


def operating_points(scores, truth):
    fpr, recall, cutoffs = roc_curve(truth, scores, drop_intermediate=False)
    affordable = np.flatnonzero(fpr <= BUDGET)
    recall_eligible = np.flatnonzero(recall >= RECALL_TARGET)
    return {
        "budget_matched": max(affordable, key=lambda i: (recall[i], -fpr[i])),
        "recall_matched": min(recall_eligible, key=lambda i: (fpr[i], -recall[i])),
    }, fpr, recall, cutoffs


def metrics(frame, truth, scores, threshold):
    prediction = scores >= threshold
    matrix = confusion_matrix(truth, prediction, labels=[0, 1])
    precision, recall, _, support = precision_recall_fscore_support(truth, prediction, labels=[0, 1], zero_division=0)
    native = {}
    for label, part in frame.groupby("original_label"):
        rows = frame.index.isin(part.index)
        correct = int((truth[rows] == prediction[rows]).sum())
        native[label] = {
            "rows": int(rows.sum()), "shared_task_correct": correct,
            "shared_label": part["label"].iloc[0], "shared_task_recall": correct / int(rows.sum()),
        }
    return {
        "confusion_matrix_normal_dos": matrix.tolist(),
        "normal_rows": int(matrix[0].sum()),
        "false_alerts": int(matrix[0, 1]),
        "false_alerts_per_10000_normal": float(10000 * matrix[0, 1] / matrix[0].sum()),
        "macro_f1": float(f1_score(truth, prediction, average="macro")),
        "per_family": {name: {"precision": float(precision[i]), "recall": float(recall[i]), "support": int(support[i])}
                       for i, name in enumerate(("normal", "DoS"))},
        "by_native_label": native,
    }


def chronological_partitions(raw):
    groups = sorted(set(raw["group"]))
    if len(groups) != 3 or any(not re.fullmatch(r"\d{4}-\d{2}-\d{2}", group) for group in groups):
        raise ValueError("Supply three independently dated capture groups.")
    prior = pd.MultiIndex.from_frame(raw.iloc[:0][list(SHARED)])
    parts, audit = {}, {}
    for role, group in zip(("fit", "tune", "check"), groups):
        current = raw[raw["group"].eq(group)]
        vectors = pd.MultiIndex.from_frame(current[list(SHARED)])
        matched = vectors.isin(prior)
        part = clean_pool([current.loc[~matched]]) if (~matched).any() else current.iloc[:0]
        if set(part["label"]) != {"normal", "DoS"}:
            raise ValueError("Normal and DoS support are required in every capture group.")
        parts[role] = part
        audit[group] = {
            "earlier_capture_exact_matches_excluded": int(matched.sum()),
            "within_capture_duplicate_conflict_or_out_of_scope_rows_excluded": int((~matched).sum() - len(part)),
        }
        prior = prior.union(vectors.unique())
    return parts, audit


def compare(manifest, observe=None):
    source = json.loads(manifest.read_text(encoding="utf-8"))
    if source.get("dataset") != "cse-cic-ids2018" or not source.get("sources"):
        raise ValueError("Provide a CIC-IDS2018 manifest from the development byte-range sampler.")
    raw, provenance = table_from_manifest(manifest)
    timestamps = pd.read_csv(manifest.parent / source["table"], usecols=["capture", "Timestamp"])
    parsed = pd.to_datetime(timestamps["Timestamp"], format="%Y-%m-%dT%H:%M:%S", errors="raise")
    if not parsed.dt.strftime("%Y-%m-%d").eq(timestamps["capture"]).all():
        raise ValueError("Observation date and declared capture differ.")
    if {item["capture_day"] for item in source["sources"]} != set(timestamps["capture"]):
        raise ValueError("Capture manifest and CSV dates differ.")
    spacing = {}
    for day, rows in timestamps.groupby("capture"):
        ordered = pd.to_datetime(rows["Timestamp"], errors="raise").sort_values()
        deltas = ordered.diff().dt.total_seconds().dropna()
        positive = deltas[deltas.gt(0)]
        spacing[str(day)] = {
            "repeated_second_transitions": int(deltas.eq(0).sum()),
            "min_positive_gap_seconds": float(positive.min()),
            "median_positive_gap_seconds": float(positive.median()),
            "max_gap_seconds": float(positive.max()),
        }
    parts, exclusion_audit = chronological_partitions(raw)
    normalized = {
        role: np.log1p(part[list(SHARED)].to_numpy(dtype=float))
        for role, part in parts.items()
    }
    truth = {role: part["label"].eq("DoS").to_numpy(dtype=int) for role, part in parts.items()}
    scale = StandardScaler().fit(normalized["fit"])
    transformed = {role: scale.transform(values) for role, values in normalized.items()}
    learners = {
        "logistic_baseline": LogisticRegression(max_iter=200, random_state=42),
        "lightgbm": LGBMClassifier(n_estimators=90, n_jobs=2, random_state=42, verbosity=-1),
        "mlp": MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=80, random_state=42),
    }
    def fit_seconds(model):
        start = perf_counter()
        if isinstance(model, LGBMClassifier):
            model.fit(pd.DataFrame(transformed["fit"], columns=SHARED), truth["fit"])
        else:
            model.fit(transformed["fit"], truth["fit"])
        return perf_counter() - start

    def score(name, values):
        if name == "blend_75_tree":
            return .75 * score("lightgbm", values) + .25 * score("mlp", values)
        if name == "lightgbm":
            values = pd.DataFrame(values, columns=SHARED)
        return learners[name].predict_proba(values)[:, 1]

    results = {}
    with threadpool_limits(limits=2):
        costs = {name: fit_seconds(model) for name, model in learners.items()}
        for name in (*learners, "blend_75_tree"):
            tuning_input = score(name, transformed["tune"])
            calibrator = LogisticRegression(random_state=42).fit(log_odds(tuning_input), truth["tune"])

            def calibrated(values):
                return calibrator.predict_proba(log_odds(score(name, values)))[:, 1]

            tune_scores = calibrated(transformed["tune"])
            check_scores = calibrated(transformed["check"])
            points, fpr, recalls, thresholds = operating_points(tune_scores, truth["tune"])
            if observe is not None:
                def predict(frame):
                    values = scale.transform(np.log1p(frame[list(SHARED)].to_numpy(dtype=float)))
                    raw_scores = score(name, values)
                    return raw_scores, calibrator.predict_proba(log_odds(raw_scores))[:, 1]

                observe(name, parts, predict, {point: thresholds[index] for point, index in points.items()})
            latencies = []
            for index in np.linspace(0, len(parts["check"]) - 1, 100, dtype=int):
                start = perf_counter()
                values = scale.transform(np.log1p(parts["check"][list(SHARED)].iloc[[index]].to_numpy(dtype=float)))
                calibrated(values)
                latencies.append((perf_counter() - start) * 1000)
            results[name] = {
                "cpu_p95_ms": float(np.quantile(latencies, .95)),
                "fit_seconds": costs.get(name),
                "comparison": {
                    point: {
                        "threshold": float(thresholds[index]) if np.isfinite(thresholds[index]) else None,
                        "tuning_fpr": float(fpr[index]), "tuning_recall": float(recalls[index]),
                        "check": metrics(parts["check"], truth["check"], check_scores, thresholds[index]),
                    }
                    for point, index in points.items()
                },
            }
    return {
        "scope": "Official byte-range sample; three captures from one source; development only",
        "capture_spacing_audit": spacing,
        "manifest_sha256": file_hash(manifest), "input": provenance, "features": SHARED,
        "exclusions_by_capture": exclusion_audit,
        "splits": {role: {"captures": sorted(set(part["group"])), "native_labels": part["original_label"].value_counts().to_dict(),
                          "shared_labels": part["label"].value_counts().to_dict()} for role, part in parts.items()},
        "provisional_fpr_budget": BUDGET, "engineering_recall_target": RECALL_TARGET, "models": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path.")
    result = compare(args.manifest)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")