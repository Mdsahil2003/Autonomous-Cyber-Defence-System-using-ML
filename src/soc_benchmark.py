"""Train offline candidates and score the fixed historical NSL-KDD benchmark."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OrdinalEncoder

from preprocess import CATEGORICAL_COLS, FEATURE_ORDER, LABEL_MAP

ROOT = Path(__file__).resolve().parents[1]
LABELS = ["normal", "DoS", "Probe", "R2L", "U2R"]
EXPECTED = {
    "KDDTrain+.txt": "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95",
    "KDDTest+.txt": "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84",
}


def load(name):
    path = ROOT / "data" / name
    checksum = sha256(path.read_bytes()).hexdigest()
    if checksum != EXPECTED[name]:
        raise ValueError(f"Unexpected dataset checksum for {name}")
    frame = pd.read_csv(path, header=None, names=[*FEATURE_ORDER, "label", "difficulty"])
    frame["label"] = frame["label"].map(LABEL_MAP)
    if frame["label"].isna().any():
        raise ValueError(f"Unknown label in {name}")
    return frame


def candidate(family, weight):
    return make_pipeline(
        ColumnTransformer(
            [("category", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1), CATEGORICAL_COLS)],
            remainder="passthrough",
        ),
        family(n_estimators=80, random_state=42, n_jobs=4, class_weight=weight),
    )


def metrics(y, predictions):
    matrix = confusion_matrix(y, predictions, labels=LABELS)
    return {
        "rows": len(y),
        "accuracy": accuracy_score(y, predictions),
        "macro_f1": f1_score(y, predictions, labels=LABELS, average="macro", zero_division=0),
        "false_positive_rate": float(matrix[0, 1:].sum() / matrix[0].sum()),
        "confusion_matrix": matrix.tolist(),
        "per_class": classification_report(y, predictions, labels=LABELS, output_dict=True, zero_division=0),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    train = load("KDDTrain+.txt")
    test = load("KDDTest+.txt")
    groups = train.groupby(FEATURE_ORDER, dropna=False)["label"].transform("nunique")
    clean = train[groups.eq(1)].drop_duplicates(FEATURE_ORDER)
    development, validation = train_test_split(clean, test_size=0.2, random_state=42, stratify=clean["label"])
    comparisons = []
    for family in (ExtraTreesClassifier, RandomForestClassifier):
        for weight in (None, "balanced"):
            estimator = candidate(family, weight)
            estimator.fit(development[FEATURE_ORDER], development["label"])
            predicted = estimator.predict(validation[FEATURE_ORDER])
            scores = metrics(validation["label"], predicted)
            comparisons.append((family, weight, scores))
    family, weight, _ = max(comparisons, key=lambda item: item[2]["macro_f1"])
    model = candidate(family, weight).fit(clean[FEATURE_ORDER], clean["label"])
    begin = perf_counter()
    predicted = model.predict(test[FEATURE_ORDER])
    batch_ms = (perf_counter() - begin) * 1000
    one = test.iloc[[0]][FEATURE_ORDER]
    start = perf_counter()
    for _ in range(25):
        model.predict(one)
    single_ms = (perf_counter() - start) * 1000 / 25
    train_features = pd.MultiIndex.from_frame(train[FEATURE_ORDER])
    matches = pd.MultiIndex.from_frame(test[FEATURE_ORDER]).isin(train_features)
    result = {
        "purpose": "Historical benchmark only",
        "production_alerting": "pending_validation",
        "dataset_sha256": EXPECTED,
        "labels": LABELS,
        "feature_count": len(FEATURE_ORDER),
        "train_counts": train["label"].value_counts().to_dict(),
        "benchmark_counts": test["label"].value_counts().to_dict(),
        "training_rows_excluded": len(train) - len(clean),
        "conflicting_training_rows": int(groups.ne(1).sum()),
        "historical_exact_feature_matches": int(matches.sum()),
        "validation_rows": len(validation),
        "development_candidates": [
            {"model": kind.__name__, "class_weight": w, "metrics": scores}
            for kind, w, scores in comparisons
        ],
        "selected_model": family.__name__,
        "selected_class_weight": weight,
        "benchmark": metrics(test["label"], predicted),
        "benchmark_without_matches": metrics(test.loc[~matches, "label"], predicted[~matches]),
        "batch_ms_per_row": batch_ms / len(test),
        "single_row_mean_ms": single_ms,
        "calibration": "none",
        "abstention": "none",
    }
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, allow_nan=False)
        output.write("\n")
    print(json.dumps({key: result[key] for key in ("selected_model", "selected_class_weight", "benchmark", "single_row_mean_ms")}))


if __name__ == "__main__":
    main()