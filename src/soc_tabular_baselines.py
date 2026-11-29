"""Reproducible CPU tabular baselines on the historical NSL-KDD development track."""
import argparse
from hashlib import sha256
from importlib.metadata import version
from itertools import product
import json
from pathlib import Path
import sys
from time import perf_counter

from lightgbm import LGBMClassifier
import numpy as np
import pandas as pd
from scipy.optimize import minimize_scalar
from scipy.special import softmax
from sklearn.compose import ColumnTransformer
from sklearn.metrics import log_loss
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from threadpoolctl import threadpool_limits
from xgboost import XGBClassifier

from soc_benchmark import EXPECTED, FEATURE_ORDER, LABELS, load
from soc_development_compare import FALSE_ALERT_BUDGET, GRID, slices
from soc_model_review import CATEGORICAL_COLS, digest, predict_scores
from soc_acceptance import summarize

SEED = 42
WEIGHTS = np.array([1, 1, 1, 8, 32])


def peak_memory():
    if sys.platform == "win32":
        from ctypes import Structure, byref, c_size_t, c_ulong, c_void_p, sizeof, windll

        class Counters(Structure):
            _fields_ = [("size", c_ulong), ("page_faults", c_ulong), ("peak", c_size_t),
                        ("other", c_size_t * 7)]

        counters = Counters()
        counters.size = sizeof(counters)
        process = windll.kernel32.GetCurrentProcess
        process.restype = c_void_p
        query = windll.psapi.GetProcessMemoryInfo
        query.argtypes = [c_void_p, c_void_p, c_ulong]
        if not query(process(), byref(counters), counters.size):
            raise OSError("Cannot query working set.")
        return counters.peak
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def train_encoded():
    parts = slices(load("KDDTrain+.txt"))
    preprocessing = ColumnTransformer([
        ("categorical", OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32), CATEGORICAL_COLS),
        ("numeric", StandardScaler(), [name for name in FEATURE_ORDER if name not in CATEGORICAL_COLS]),
    ])
    preprocessing.fit(parts["fit"][FEATURE_ORDER])
    return parts, preprocessing


def probabilities(values, temperature):
    return softmax(np.log(np.clip(values, 1e-12, 1.0)) / temperature, axis=1)


def select_thresholds(scores, labels):
    actual = pd.Categorical(labels, categories=LABELS).codes.astype(int)
    best = None
    for threshold in product(GRID, repeat=2):
        predicted = pd.Categorical(predict_scores(scores, LABELS, threshold), categories=LABELS).codes
        matrix = np.bincount(len(LABELS) * actual + predicted, minlength=len(LABELS)**2).reshape(len(LABELS), -1)
        false_alerts = int(matrix[0, 1:].sum())
        if false_alerts > FALSE_ALERT_BUDGET * matrix[0].sum():
            continue
        class_recall = matrix.diagonal() / matrix.sum(axis=1)
        macro = np.mean(2 * matrix.diagonal() / (matrix.sum(axis=0) + matrix.sum(axis=1)))
        key = (min(class_recall[-2:]), sum(class_recall[-2:]), macro, -false_alerts)
        if best is None or key > best[0]:
            best = (key, threshold)
    return best


def evaluate(parts, preprocessing, score_output=None):
    matrices = {key: preprocessing.transform(frame[FEATURE_ORDER]).astype(np.float32) for key, frame in parts.items()}
    targets = {key: pd.Categorical(frame["label"], categories=LABELS).codes.astype(int) for key, frame in parts.items()}
    fit_target = targets["fit"]
    tune_target = targets["threshold_tuning"]
    truth = parts["development_check"]["label"]
    models = {
        "lightgbm": lambda: LGBMClassifier(n_estimators=100, n_jobs=2, random_state=SEED, verbosity=-1),
        "xgboost": lambda: XGBClassifier(n_estimators=100, max_depth=6, n_jobs=2, random_state=SEED, tree_method="hist"),
        "mlp": lambda: MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=24, batch_size=512, random_state=SEED),
    }
    results, blend = {}, None
    with threadpool_limits(limits=2):
        for name, create in models.items():
            for weighted in (False, True):
                key = name + ("_rare_weighted" if weighted else "_unweighted")
                model = create()
                start = perf_counter()
                if name == "mlp" and weighted:
                    indices = np.repeat(np.arange(len(fit_target)), WEIGHTS[fit_target])
                    model.fit(matrices["fit"][indices], fit_target[indices])
                elif weighted:
                    model.fit(matrices["fit"], fit_target, sample_weight=WEIGHTS[fit_target])
                else:
                    model.fit(matrices["fit"], fit_target)
                training_seconds = perf_counter() - start
                raw_tune = model.predict_proba(matrices["threshold_tuning"])
                temperature = float(minimize_scalar(
                    lambda t: log_loss(tune_target, probabilities(raw_tune, t), labels=np.arange(len(LABELS))),
                    bounds=(0.25, 4), method="bounded",
                ).x)
                tune_scores = probabilities(raw_tune, temperature)
                selection = select_thresholds(tune_scores, parts["threshold_tuning"]["label"])
                threshold = selection[1] if selection else (1.01, 1.01)
                raw_check = model.predict_proba(matrices["development_check"])
                check_scores = probabilities(raw_check, temperature)
                predictions = predict_scores(check_scores, LABELS, threshold)
                elapsed = []
                check = parts["development_check"][FEATURE_ORDER]
                for index in np.linspace(0, len(check) - 1, 60, dtype=int):
                    begin = perf_counter()
                    values = preprocessing.transform(check.iloc[[index]]).astype(np.float32)
                    predict_scores(probabilities(model.predict_proba(values), temperature), LABELS, threshold)
                    elapsed.append((perf_counter() - begin) * 1000)
                metrics = summarize(parts["development_check"], predictions, elapsed)
                false_alerts = sum(metrics["confusion_matrix"][0][1:])
                metrics.update({
                    "false_alert_count": false_alerts,
                    "false_alerts_per_10000_normal": false_alerts * 10000 / int(truth.eq("normal").sum()),
                    "thresholds": threshold, "threshold_policy_met_tune_budget": selection is not None,
                    "training_seconds": training_seconds, "cumulative_peak_process_rss_bytes": peak_memory(),
                    "temperature": temperature,
                    "check_log_loss_before": log_loss(targets["development_check"], raw_check, labels=np.arange(len(LABELS))),
                    "check_log_loss_after": log_loss(targets["development_check"], check_scores, labels=np.arange(len(LABELS))),
                })
                results[key] = metrics
                if name != "mlp" and selection and (blend is None or selection[0] > blend[0]):
                    blend = (selection[0], key, tune_scores, check_scores)
    if score_output and blend:
        with score_output.open("xb") as stream:
            np.savez_compressed(stream, model=blend[1], tune_scores=blend[2], check_scores=blend[3],
                                tune_rows=parts["threshold_tuning"].index.to_numpy(),
                                check_rows=parts["development_check"].index.to_numpy(), labels=np.array(LABELS))
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--scores", type=Path)
    args = parser.parse_args()
    if args.output.exists() or (args.scores and args.scores.exists()):
        parser.error("Choose new output paths.")
    partitions, transform = train_encoded()
    report = {
        "scope": "previously consulted historical development data only",
        "training_data_sha256": EXPECTED["KDDTrain+.txt"],
        "versions": {name: version(name) for name in ("scikit-learn", "lightgbm", "xgboost")},
        "seed": SEED, "rare_weights": dict(zip(LABELS, map(int, WEIGHTS))),
        "provisional_false_alert_budget_per_10000": 50,
        "splits": {name: {
            "class_counts": frame["label"].value_counts().to_dict(),
            "ordered_row_index_sha256": sha256(frame.index.to_numpy(dtype="<i8").tobytes()).hexdigest(),
        } for name, frame in partitions.items()},
        "models": evaluate(partitions, transform, args.scores),
    }
    report["scores_sha256"] = digest(args.scores) if args.scores and args.scores.exists() else None
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")