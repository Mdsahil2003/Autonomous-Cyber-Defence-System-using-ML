"""Compare model policies on historical development data. No holdout input."""
import argparse
from itertools import product
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, train_test_split

from soc_acceptance import load_frozen, summarize
from soc_model_review import (
    CATEGORICAL_COLS, EXPECTED, FEATURE_ORDER, LABELS, RARE, ROOT,
    candidate, clean_training, digest, load, predict_scores,
)

FALSE_ALERT_BUDGET = 0.005
GRID = (0.02, 0.04, 0.08, 0.12, 0.2, 0.35, 0.6, 1.01)
WEIGHTS = {"normal": 1, "DoS": 1, "Probe": 1, "R2L": 8, "U2R": 32}


def audit(train, historical):
    configured_features = json.loads((ROOT / "models/feature_order.json").read_text(encoding="utf-8"))
    if FEATURE_ORDER != configured_features or len(set(FEATURE_ORDER)) != 41:
        raise ValueError("Development features do not match the network classifier contract.")
    disagreement = train.groupby(FEATURE_ORDER)["label"].transform("nunique") > 1
    numeric = train[[name for name in FEATURE_ORDER if name not in CATEGORICAL_COLS]]
    missing = int(train.isna().sum().sum())
    if missing or not np.isfinite(numeric.to_numpy()).all():
        raise ValueError("Missing or nonfinite development features.")
    return {
        "sources": EXPECTED,
        "collection_time_available": False,
        "incident_group_id_available": False,
        "source": "Bundled NSL-KDD training and previously consulted historical benchmark",
        "labels": LABELS,
        "missing_cells": missing,
        "development_counts": train["label"].value_counts().to_dict(),
        "duplicate_feature_vectors": int(train.duplicated(FEATURE_ORDER).sum()),
        "rows_in_conflicting_feature_groups": int(disagreement.sum()),
        "excluded_from_development": len(train) - len(clean_training(train)),
        "historical_holdout_novel_category_values": {
            name: sorted(set(historical[name]) - set(train[name])) for name in CATEGORICAL_COLS
        },
    }


def slices(train):
    clean = clean_training(train)
    development, check = train_test_split(clean, test_size=0.20, random_state=42, stratify=clean["label"])
    fit, tune = train_test_split(development, test_size=0.25, random_state=91, stratify=development["label"])
    parts = {"fit": fit, "threshold_tuning": tune, "development_check": check}
    for first, second in (("fit", "threshold_tuning"), ("fit", "development_check"), ("threshold_tuning", "development_check")):
        a = pd.MultiIndex.from_frame(parts[first][FEATURE_ORDER])
        b = pd.MultiIndex.from_frame(parts[second][FEATURE_ORDER])
        if a.isin(b).any():
            raise ValueError(f"Repeated feature vectors across {first} and {second}.")
    return parts


def tune_policy(model, tune):
    scores = model.predict_proba(tune[FEATURE_ORDER])
    truth = pd.Categorical(tune["label"], categories=LABELS).codes
    rare_index = [LABELS.index(label) for label in RARE]
    best = None
    for thresholds in product(GRID, repeat=2):
        predictions = predict_scores(scores, model.classes_, thresholds)
        predicted = pd.Categorical(predictions, categories=LABELS).codes
        matrix = np.bincount(len(LABELS) * truth + predicted, minlength=len(LABELS)**2).reshape(len(LABELS), -1)
        false_alerts = int(matrix[0, 1:].sum())
        if false_alerts / matrix[0].sum() > FALSE_ALERT_BUDGET:
            continue
        recalls = (matrix.diagonal() / matrix.sum(axis=1))[rare_index]
        macro_f1 = np.mean(2 * matrix.diagonal() / (matrix.sum(axis=0) + matrix.sum(axis=1)))
        rank = (min(recalls), sum(recalls), macro_f1, -false_alerts)
        if best is None or rank > best[0]:
            best = (rank, thresholds)
    return None if best is None else best[1]


def profile(frame, model, policy):
    features = frame[FEATURE_ORDER]
    predicted = policy(model, features)
    elapsed = []
    for index in np.linspace(0, len(frame) - 1, num=min(80, len(frame)), dtype=int):
        start = perf_counter()
        policy(model, features.iloc[[index]])
        elapsed.append((perf_counter() - start) * 1000)
    result = summarize(frame, predicted, elapsed)
    confusion = np.array(result["confusion_matrix"])
    positives = int(confusion[0, 1:].sum())
    result["false_alert_count"] = positives
    result["false_alerts_per_10000_normal"] = positives * 10000 / int(confusion[0].sum())
    result["false_positives_normal_predicted_as"] = {
        label: int(confusion[0, index]) for index, label in enumerate(LABELS) if index
    }
    result["rare_errors"] = {
        label: {
            "true_positive": int(confusion[index, index]),
            "false_negative": int(confusion[index].sum() - confusion[index, index]),
            "false_positive": int(confusion[:, index].sum() - confusion[index, index]),
            "missed_as": {other: int(confusion[index, i]) for i, other in enumerate(LABELS) if index != i},
        }
        for index, label in enumerate(LABELS) if label in RARE
    }
    return result


def legacy_policy(model, features):
    from deploy import _build_feature_array

    encoded = pd.DataFrame([_build_feature_array(row) for row in features.to_dict("records")], columns=FEATURE_ORDER)
    return model.predict(encoded)


def threshold_policy(thresholds):
    def predict(model, features):
        return predict_scores(model.predict_proba(features), model.classes_, thresholds)
    return predict


def eligible(candidate, baseline):
    rare_recalls = [candidate["per_class"][label]["recall"] for label in RARE]
    reference = [baseline["per_class"][label]["recall"] for label in RARE]
    return (
        candidate["false_positive_rate"] <= FALSE_ALERT_BUDGET
        and all(actual >= original for actual, original in zip(rare_recalls, reference))
        and (rare_recalls != reference or candidate["false_alert_count"] < baseline["false_alert_count"])
    )


def evaluate():
    from deploy import model as active

    manifest = ROOT / "models/soc_acceptance_v1/manifest.json"
    current, current_thresholds = load_frozen(manifest, digest(manifest))
    train, historical = (load(name) for name in ("KDDTrain+.txt", "KDDTest+.txt"))
    data_audit = audit(train, historical)
    parts = slices(train)
    fit, tune, check = (parts[name] for name in ("fit", "threshold_tuning", "development_check"))
    candidates = {
        "weighted_random_forest": candidate(RandomForestClassifier, WEIGHTS),
        "balanced_extra_trees_sigmoid": CalibratedClassifierCV(
            candidate(ExtraTreesClassifier, "balanced"), method="sigmoid",
            cv=StratifiedKFold(3, shuffle=True, random_state=23), ensemble=False,
        ),
    }
    results = {
        "active_bundled_descriptive": profile(check, active, legacy_policy),
        "frozen": profile(check, current, threshold_policy(current_thresholds)),
    }
    policies = {"frozen": (current, threshold_policy(current_thresholds))}
    thresholds = {"frozen": current_thresholds}
    for name, model in candidates.items():
        model.fit(fit[FEATURE_ORDER], fit["label"])
        cutoff = tune_policy(model, tune)
        thresholds[name] = cutoff
        if cutoff is None:
            results[name] = {"status": "No eligible policy on threshold-tuning rows"}
            continue
        policy = threshold_policy(cutoff)
        policies[name] = (model, policy)
        results[name] = profile(check, model, policy)

    alternatives = [name for name in candidates if "rare_errors" in results[name] and eligible(results[name], results["frozen"])]
    choice = max(alternatives, key=lambda name: results[name]["macro_f1"], default="frozen")
    historical_matches = pd.MultiIndex.from_frame(historical[FEATURE_ORDER]).isin(
        pd.MultiIndex.from_frame(train[FEATURE_ORDER])
    )
    # Historical context only. Remove exact development matches before evaluating transfer.
    stress = historical.loc[~historical_matches]
    transfer = {"active_bundled": profile(stress, active, legacy_policy)}
    for name, (model, policy) in policies.items():
        transfer[name] = profile(stress, model, policy)
    return {
        "scope": "historical development comparison only",
        "audit": data_audit,
        "frozen_manifest_sha256": digest(manifest),
        "scikit_learn": sklearn.__version__,
        "split_counts": {name: frame["label"].value_counts().to_dict() for name, frame in parts.items()},
        "exact_feature_overlap_across_development_splits": 0,
        "provisional_max_false_alerts_per_10000_normal": FALSE_ALERT_BUDGET * 10000,
        "active_development_score_has_unresolved_legacy_training_overlap": True,
        "class_weights": {"weighted_random_forest": WEIGHTS, "balanced_extra_trees_sigmoid": "balanced"},
        "threshold_grid": GRID,
        "thresholds": thresholds,
        "development_check": results,
        "provisional_development_selection": choice,
        "historical_rows_excluded_for_exact_development_match": int(historical_matches.sum()),
        "historical_stress_after_development_selection": transfer,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error("Choose a new output path.")
    result = evaluate()
    with arguments.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, allow_nan=False)
        output.write("\n")
    print(f"Development comparison complete. Selected for exploration: {result['provisional_development_selection']}.")