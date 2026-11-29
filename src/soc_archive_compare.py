"""Compare binary alerting models on capture-separated CIC archive samples."""
import argparse
import json
from pathlib import Path
from time import perf_counter

from lightgbm import LGBMClassifier
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits
from xgboost import XGBClassifier

from soc_archive_audit import SPLITS
from soc_modern_compare import BUDGET, log_odds, metrics, operating_points
from soc_multi_dataset import CIC_2018, SHARED, file_hash

NATIVE = {*CIC_2018, "brute force -web", "brute force -xss", "sql injection"}
ROLES = ("fit", "tune", "check")


def partitions(raw):
    raw = raw.copy()
    raw["normalized"] = raw["original_label"].str.strip().str.casefold()
    raw["label"] = raw["normalized"].map(lambda label: "normal" if label == "benign" else "DoS")
    raw["role"] = raw["capture"].map(SPLITS)
    if not raw["role"].isin(ROLES).all():
        raise ValueError("Sample contains an unexpected or quarantined capture.")
    earlier = pd.MultiIndex.from_frame(raw.iloc[:0][list(SHARED)])
    parts, exclusions = {}, {}
    for role in ROLES:
        part = raw.loc[raw["role"].eq(role)]
        unknown = ~part["normalized"].isin(NATIVE)
        recognized = part.loc[~unknown]
        fingerprints = recognized.drop_duplicates("row_fingerprint")
        vectors = pd.MultiIndex.from_frame(fingerprints[list(SHARED)])
        overlap = vectors.isin(earlier)
        disjoint = fingerprints.loc[~overlap]
        grouped = disjoint.groupby(list(SHARED))
        conflicts = grouped["normalized"].transform("nunique").gt(1)
        disjoint = disjoint.assign(unambiguous_udp=grouped["Protocol"].transform("min").eq(17)
                                                   & grouped["Protocol"].transform("max").eq(17))
        # Keep unique measurement vectors for fitting and evaluation so repeated flows cannot dominate metrics.
        clean = disjoint.loc[~conflicts].drop_duplicates(list(SHARED)).reset_index(drop=True)
        if set(clean["label"]) != {"normal", "DoS"}:
            raise ValueError(f"Both normal and attack labels are required in {role}.")
        parts[role] = clean
        exclusions[role] = {
            "input_rows": len(part), "unsupported_label_rows": int(unknown.sum()),
            "input_native_labels": part["original_label"].value_counts().to_dict(),
            "raw_duplicate_rows": len(recognized) - len(fingerprints),
            "earlier_role_vector_overlap": int(overlap.sum()),
            "conflicting_native_label_vectors_rows": int(conflicts.sum()),
            "same_label_vector_duplicates": len(disjoint) - int(conflicts.sum()) - len(clean),
        }
        earlier = earlier.union(vectors.unique())
    return parts, exclusions


def scored_metrics(frame, truth, scores, threshold):
    report = metrics(frame, truth, scores, threshold)
    report["confusion_matrix_normal_attack"] = report.pop("confusion_matrix_normal_dos")
    report["per_family"]["attack"] = report["per_family"].pop("DoS")
    for entry in report["by_native_label"].values():
        if entry["shared_label"] == "DoS":
            entry["shared_label"] = "attack"
    udp = (truth == 0) & frame["unambiguous_udp"].to_numpy()
    udp_count = int(udp.sum())
    udp_alerts = int(((scores >= threshold) & udp).sum())
    report["publisher_coded_benign_udp"] = {
        "rows": udp_count, "false_alerts": udp_alerts,
        "false_alerts_per_10000": 10000 * udp_alerts / udp_count if udp_count else None,
    }
    return report


def compare_models(parts, observe_budget=None):
    preprocessing = StandardScaler().fit(np.log1p(parts["fit"][list(SHARED)]))
    def transform(frame):
        return preprocessing.transform(np.log1p(frame[list(SHARED)]))

    vectors = {role: transform(frame) for role, frame in parts.items()}
    truths = {role: frame["label"].ne("normal").to_numpy(dtype=int) for role, frame in parts.items()}
    support = parts["fit"]["normalized"].value_counts()
    weight_map = (support.max() / support).pow(.5).clip(upper=12)
    weights = parts["fit"]["normalized"].map(weight_map).to_numpy()
    weights /= weights.mean()
    results = {}

    with threadpool_limits(limits=2):
        for regime in ("unweighted", "rare_weighted"):
            models = {
                "lightgbm": LGBMClassifier(n_estimators=90, n_jobs=2, random_state=42, verbosity=-1),
                "xgboost": XGBClassifier(n_estimators=90, max_depth=6, tree_method="hist", n_jobs=2, random_state=42),
                "mlp": MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=80, random_state=42),
            }
            for name, model in models.items():
                fit = pd.DataFrame(vectors["fit"], columns=SHARED) if name == "lightgbm" else vectors["fit"]
                labels = truths["fit"]
                fit_options = {}
                if regime == "rare_weighted":
                    if name == "mlp":
                        # The pinned scikit-learn MLP lacks sample_weight.
                        selected = np.random.default_rng(42).choice(len(labels), size=len(labels),
                                                                   p=weights / weights.sum())
                        fit, labels = fit[selected], labels[selected]
                    else:
                        fit_options["sample_weight"] = weights
                model.fit(fit, labels, **fit_options)

            def score(name, matrix):
                if name == "blend_75_tree":
                    return .75 * score("lightgbm", matrix) + .25 * score("mlp", matrix)
                if name == "lightgbm":
                    matrix = pd.DataFrame(matrix, columns=SHARED)
                return models[name].predict_proba(matrix)[:, 1].astype(np.float64)

            policy_results = {}
            for name in (*models, "blend_75_tree"):
                tune = score(name, vectors["tune"])
                calibration = LogisticRegression(random_state=42).fit(log_odds(tune), truths["tune"])

                def calibrated(probability):
                    return calibration.predict_proba(log_odds(probability))[:, 1]

                tune_scores = calibrated(tune)
                check_scores = calibrated(score(name, vectors["check"]))
                points, fpr, recall, thresholds = operating_points(tune_scores, truths["tune"])
                if observe_budget is not None:
                    def predict(frame):
                        return calibrated(score(name, transform(frame)))

                    observe_budget(regime, name, predict, thresholds[points["budget_matched"]],
                                   truths["check"], check_scores)
                latency = []
                for index in np.linspace(0, len(check_scores) - 1, 100, dtype=int):
                    start = perf_counter()
                    calibrated(score(name, transform(parts["check"].iloc[[index]])))
                    latency.append((perf_counter() - start) * 1000)
                policy_results[name] = {
                    "cpu_p95_ms": float(np.quantile(latency, .95)),
                    "calibration_slope": float(calibration.coef_[0, 0]),
                    "comparison": {
                        policy: {
                            "threshold": float(thresholds[idx]) if np.isfinite(thresholds[idx]) else None,
                            "tune_false_alert_rate": float(fpr[idx]),
                            "tune_attack_recall": float(recall[idx]),
                            "check": scored_metrics(parts["check"], truths["check"], check_scores, thresholds[idx]),
                        }
                        for policy, idx in points.items()
                    },
                }
            results[regime] = policy_results
    return results, weight_map.to_dict()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output path.")
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    if file_hash(args.sample) != inventory["sample_sha256"] or inventory["split_by_capture"] != SPLITS:
        parser.error("Sample or split differs from the completed audit.")
    raw = pd.read_csv(args.sample).rename(columns={
        "Flow Duration": "duration_seconds", "Tot Fwd Pkts": "forward_packets",
        "Tot Bwd Pkts": "reverse_packets", "Label": "original_label",
    })
    raw["duration_seconds"] = raw["duration_seconds"] / 1_000_000
    parts, exclusions = partitions(raw)
    del raw
    fits, weights = compare_models(parts)
    results = {
        "purpose": "Historical capture-separated development stress; no production holdout",
        "task": "Binary alerting with native label breakdown; native subtype precision is undefined",
        "features": SHARED, "provisional_fpr_budget": BUDGET,
        "sample_sha256": inventory["sample_sha256"], "exclusions": exclusions,
        "splits": {role: {
            "captures": sorted(set(part["capture"])), "rows": len(part),
            "native_support": part["original_label"].value_counts().to_dict(),
            "publisher_coded_benign_udp": int((part["role"].eq(role) & part["label"].eq("normal") & part["unambiguous_udp"]).sum()),
        } for role, part in parts.items()},
        "relative_fit_weights_by_native_label": weights, "models": fits,
    }
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(results, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
