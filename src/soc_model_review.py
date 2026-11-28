"""Audit historical errors, tune on NSL-KDD training data, and score a sealed holdout."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from time import perf_counter

import sklearn
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.model_selection import train_test_split

from soc_benchmark import (
    CATEGORICAL_COLS, EXPECTED, FEATURE_ORDER, LABELS, ROOT, candidate, load, metrics,
)

FAMILIES = {cls.__name__: cls for cls in (RandomForestClassifier, ExtraTreesClassifier)}
RARE = ("R2L", "U2R")
# Historical observed FPR, used only as a development proxy.
PROXY_BUDGET = 0.0274


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def clean_training(train):
    disagreement = train.groupby(FEATURE_ORDER)["label"].transform("nunique").gt(1)
    return train[~disagreement].drop_duplicates(FEATURE_ORDER)


def predict_scores(scores, classes, thresholds):
    labels = np.asarray(classes)
    predicted = labels[scores.argmax(axis=1)].copy()
    rare_scores = scores[:, [list(classes).index(label) for label in RARE]]
    eligible = rare_scores >= thresholds
    choice = np.where(eligible, rare_scores, -1).argmax(axis=1)
    override = eligible.any(axis=1)
    predicted[override] = np.asarray(RARE)[choice[override]]
    return predicted


def tune_policy(scores, classes, truth):
    best = None
    for thresholds in product((0.08, 0.15, 0.25, 0.4, 0.6, 1.01), repeat=2):
        result = metrics(truth, predict_scores(scores, classes, thresholds))
        if result["false_positive_rate"] > PROXY_BUDGET:
            continue
        recalls = [result["per_class"][label]["recall"] for label in RARE]
        rank = (min(recalls), sum(recalls), result["macro_f1"])
        if best is None or rank > best[0]:
            best = (rank, thresholds)
    return None if best is None else best[1]


def score(model, frame, thresholds):
    features = frame[FEATURE_ORDER]
    probabilities = model.predict_proba(features)
    start = perf_counter()
    for index in range(min(25, len(features))):
        predict_scores(model.predict_proba(features.iloc[[index]]), model.classes_, thresholds)
    latency = (perf_counter() - start) * 1000 / min(25, len(features))
    result = metrics(frame["label"], predict_scores(probabilities, model.classes_, thresholds))
    result["single_row_mean_ms"] = latency
    return result


def historical_audit(train, test, predicted):
    columns = [*FEATURE_ORDER, "subtype", "difficulty"]
    raw_train = pd.read_csv(ROOT / "data/KDDTrain+.txt", names=columns)
    raw_test = pd.read_csv(ROOT / "data/KDDTest+.txt", names=columns)
    seen = set(raw_train["subtype"])
    errors = {}
    for label in RARE:
        mask = test["label"].eq(label)
        breakdown = pd.DataFrame({
            "subtype": raw_test.loc[mask, "subtype"],
            "correct": predicted[mask] == label,
        }).groupby("subtype")["correct"].agg(["size", "sum"])
        errors[label] = {
            "train": int(train["label"].eq(label).sum()),
            "test": int(mask.sum()),
            "unseen_subtype_rows": int((mask & ~raw_test["subtype"].isin(seen)).sum()),
            "predicted_as": pd.Series(predicted[mask]).value_counts().to_dict(),
            "subtypes": {
                name: {"seen_in_train": name in seen, "rows": int(row["size"]), "correct": int(row["sum"])}
                for name, row in breakdown.iterrows()
            },
        }
    return {
        "train_duplicate_features": int(train.duplicated(FEATURE_ORDER).sum()),
        "test_duplicate_features": int(test.duplicated(FEATURE_ORDER).sum()),
        "cross_split_matches": int(
            pd.MultiIndex.from_frame(test[FEATURE_ORDER]).isin(pd.MultiIndex.from_frame(train[FEATURE_ORDER])).sum()
        ),
        "category_values_unseen_in_training": {
            name: sorted(set(test[name]) - set(train[name])) for name in CATEGORICAL_COLS
        },
        "rare_class_errors": errors,
    }


def develop(train):
    clean = clean_training(train)
    development, check = train_test_split(clean, test_size=0.20, random_state=42, stratify=clean["label"])
    fit, tune = train_test_split(development, test_size=0.25, random_state=91, stratify=development["label"])
    results = []
    for family in FAMILIES.values():
        model = candidate(family, "balanced").fit(fit[FEATURE_ORDER], fit["label"])
        thresholds = tune_policy(model.predict_proba(tune[FEATURE_ORDER]), model.classes_, tune["label"])
        results.append({
            "family": family.__name__,
            "argmax": score(model, check, (1.01, 1.01)),
            "thresholds": thresholds,
            "thresholded": score(model, check, thresholds) if thresholds else None,
        })
    baseline = results[0]["argmax"]
    eligible = [
        item for item in results
        if item["thresholded"]
        and item["thresholded"]["false_positive_rate"] <= PROXY_BUDGET
        and all(item["thresholded"]["per_class"][label]["recall"] >= baseline["per_class"][label]["recall"] for label in RARE)
        and any(item["thresholded"]["per_class"][label]["recall"] > baseline["per_class"][label]["recall"] for label in RARE)
    ]
    selected = max(eligible, key=lambda item: item["thresholded"]["macro_f1"], default=None)
    historical = candidate(RandomForestClassifier, "balanced").fit(clean[FEATURE_ORDER], clean["label"])
    test = load("KDDTest+.txt")
    return {
        "training_sha256": EXPECTED["KDDTrain+.txt"],
        "scikit_learn": sklearn.__version__,
        "proxy_false_positive_budget": PROXY_BUDGET,
        "splits": {name: frame["label"].value_counts().to_dict() for name, frame in (
            ("fit", fit), ("threshold_tuning", tune), ("development_check", check))},
        "candidates": results,
        "selected_for_further_validation": (
            {"family": selected["family"], "thresholds": selected["thresholds"]} if selected else None
        ),
        "historical_error_audit": historical_audit(train, test, historical.predict(test[FEATURE_ORDER])),
    }


def evaluate(train, holdout, plan_path, result_path, freeze_manifest):
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    required = ("approval_reference", "operational_basis", "provenance", "extractor_version", "label_protocol")
    if any(not isinstance(plan.get(key), str) or not plan[key].strip() for key in required):
        raise ValueError("Document approved thresholds, label provenance and extractor version before scoring.")
    if digest(holdout) != plan["holdout_sha256"] or digest(result_path) != plan["development_sha256"]:
        raise ValueError("Input hashes differ from the preregistered evaluation plan.")
    if digest(holdout) in EXPECTED.values():
        raise ValueError("Historical files cannot serve as the acceptance holdout.")
    development_artifact = json.loads(result_path.read_text(encoding="utf-8"))
    if (
        development_artifact["training_sha256"] != EXPECTED["KDDTrain+.txt"]
        or development_artifact["scikit_learn"] != sklearn.__version__
    ):
        raise ValueError("Use the recorded training data and scikit-learn version.")
    selection = development_artifact["selected_for_further_validation"]
    if selection is None:
        raise ValueError("Development evidence did not identify an eligible candidate.")
    support = plan["minimum_class_support"]
    recall = plan["minimum_recall"]
    fpr = plan["maximum_false_positive_rate"]
    if set(support) != set(LABELS) or any(type(value) is not int or value < 1 for value in support.values()):
        raise ValueError("Specify positive minimum support for each class.")
    if set(recall) != set(LABELS) or any(not 0 < value <= 1 for value in recall.values()) or not 0 < fpr < 1:
        raise ValueError("Specify valid acceptance limits for every class and the false-alert rate.")
    metadata = ["row_id", "group_id", "observed_at", "label"]
    frame = pd.read_csv(holdout, dtype={name: str for name in metadata + CATEGORICAL_COLS}, keep_default_na=False)
    if set(frame) != set(FEATURE_ORDER + metadata) or frame.empty:
        raise ValueError("Holdout schema mismatch or empty holdout.")
    if frame[metadata].eq("").any().any() or frame["row_id"].duplicated().any():
        raise ValueError("Require unique row IDs, group IDs, observed times and labels.")
    utc_suffix = r"(?:Z|\+00:00)$"
    time_fields = ["development_cutoff", "holdout_start", "holdout_end"]
    if not frame["observed_at"].str.contains(utc_suffix, regex=True).all() or any(
        not str(plan[field]).endswith(("Z", "+00:00")) for field in time_fields
    ):
        raise ValueError("Use explicit UTC timestamps for observations and time windows.")
    timestamps = pd.to_datetime(frame["observed_at"], utc=True, errors="raise")
    start = pd.to_datetime(plan["holdout_start"], utc=True)
    end = pd.to_datetime(plan["holdout_end"], utc=True)
    if not pd.to_datetime(plan["development_cutoff"], utc=True) < start < end or not timestamps.between(start, end, inclusive="left").all():
        raise ValueError("Holdout timestamps must be inside a later, non-overlapping window.")
    development_group_file = plan_path.parent / plan["development_group_file"]
    if digest(development_group_file) != plan["development_group_sha256"]:
        raise ValueError("Development group manifest hash mismatch.")
    groups = set(development_group_file.read_text(encoding="utf-8").splitlines())
    if not groups or groups.intersection(frame["group_id"]):
        raise ValueError("Missing development groups or group overlap.")
    counts = frame["label"].value_counts()
    if set(counts.index) != set(LABELS) or any(counts[label] < support[label] for label in LABELS):
        raise ValueError("Unknown labels or insufficient class support.")
    from soc_acceptance import load_frozen, paired_results

    model, thresholds = load_frozen(freeze_manifest, plan["freeze_manifest_sha256"])
    maximum_latency = plan["maximum_p95_latency_ms"]
    if type(maximum_latency) not in (int, float) or not np.isfinite(maximum_latency) or maximum_latency <= 0:
        raise ValueError("Specify a finite positive p95 inference budget.")
    categories = model.named_steps["columntransformer"].named_transformers_["category"].categories_
    allowed_categories = dict(zip(CATEGORICAL_COLS, map(set, categories)))
    for name in FEATURE_ORDER:
        if name in CATEGORICAL_COLS:
            if not set(frame[name]).issubset(allowed_categories[name]):
                raise ValueError(f"Unseen category in {name}.")
            continue
        values = pd.to_numeric(frame[name], errors="raise")
        rate = name.endswith("_rate")
        if not np.isfinite(values).all() or not values.between(0, 1 if rate else 2**53 - 1).all() or (
            not rate and (values % 1 != 0).any()
        ):
            raise ValueError(f"Invalid numeric feature {name}.")
        frame[name] = values
    keys = pd.MultiIndex.from_frame(frame[FEATURE_ORDER])
    historical = pd.concat([train[FEATURE_ORDER], load("KDDTest+.txt")[FEATURE_ORDER]], ignore_index=True)
    if keys.has_duplicates or keys.isin(pd.MultiIndex.from_frame(historical)).any():
        raise ValueError("Exact feature duplicates within the holdout or across historical data.")

    result, baseline = paired_results(frame, model, thresholds)
    group_counts = frame.groupby("label")["group_id"].nunique()
    independent_groups = frame["group_id"].is_unique
    return {
        "plan_sha256": digest(plan_path),
        "holdout_sha256": digest(holdout),
        "freeze_manifest_sha256": digest(freeze_manifest),
        "class_counts": counts.to_dict(),
        "distinct_groups_by_class": group_counts.to_dict(),
        "one_row_per_group": independent_groups,
        "result": result,
        "active_baseline": baseline,
        "passes_recorded_limits": bool(
            independent_groups
            and result["false_positive_rate_wilson_95"][1] <= fpr
            and result["single_row_latency_ms"]["p95"] <= maximum_latency
            and all(result["row_level_wilson_95"][label]["recall"][0] >= recall[label] for label in LABELS)
        ),
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--holdout", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--development-results", type=Path)
    parser.add_argument("--freeze-manifest", type=Path)
    args = parser.parse_args()
    if any((args.holdout, args.plan, args.development_results, args.freeze_manifest)) and not all((args.holdout, args.plan, args.development_results, args.freeze_manifest)):
        parser.error("Supply holdout, plan, development results, and freeze manifest together.")
    if args.output.exists():
        parser.error("Choose a new output path.")
    train = load("KDDTrain+.txt")
    result = evaluate(train, args.holdout, args.plan, args.development_results, args.freeze_manifest) if args.holdout else develop(train)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, allow_nan=False)
        output.write("\n")


if __name__ == "__main__":
    main()