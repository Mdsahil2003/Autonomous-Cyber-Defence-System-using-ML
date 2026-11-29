"""Compare tabular learners on the historical NSL-KDD development protocol."""
import argparse
from importlib.metadata import version
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
import sklearn
import torch
from sklearn.compose import ColumnTransformer
from sklearn.metrics import accuracy_score, average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from soc_tabular_baselines import peak_memory
from soc_development_compare import FALSE_ALERT_BUDGET, WEIGHTS, profile, slices, tune_policy
from soc_model_review import CATEGORICAL_COLS, EXPECTED, FEATURE_ORDER, LABELS, RARE, load, metrics, predict_scores

SEED = 42
BATCH_SIZE = 1024
NUMERIC = [name for name in FEATURE_ORDER if name not in CATEGORICAL_COLS]
DEFAULT_SUPERVISED = ("tabnet", "feature_vector_cnn", "tabular_resnet", "feature_attention")
SUPERVISED = (*DEFAULT_SUPERVISED, "feature_vector_resnet")
DEFAULT_FAMILIES = (*DEFAULT_SUPERVISED, "normal_autoencoder")
FAMILIES = (*SUPERVISED, "normal_autoencoder")


def preprocessor():
    return ColumnTransformer([
        ("numeric", make_pipeline(FunctionTransformer(np.log1p), StandardScaler()), NUMERIC),
        ("category", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CATEGORICAL_COLS),
    ])


def residual():
    return nn.Sequential(nn.LayerNorm(64), nn.Linear(64, 64), nn.GELU(), nn.Linear(64, 64))


class ResidualClassifier(nn.Module):
    def __init__(self, width):
        super().__init__()
        self.project = nn.Linear(width, 64)
        self.blocks = nn.ModuleList([residual() for _ in range(3)])
        self.output = nn.Linear(64, len(LABELS))

    def forward(self, features):
        value = self.project(features)
        for block in self.blocks:
            value = value + block(value)
        return self.output(value)


class FeatureAttention(nn.Module):
    def __init__(self, category_widths):
        super().__init__()
        self.category_widths = category_widths
        self.numeric_weight = nn.Parameter(torch.randn(len(NUMERIC), 16) * 0.02)
        self.numeric_bias = nn.Parameter(torch.randn(len(NUMERIC), 16) * 0.02)
        self.category = nn.ModuleList(nn.Linear(width, 16) for width in category_widths)
        self.encoder = nn.TransformerEncoderLayer(16, 2, 32, batch_first=True, dropout=0.0)
        self.output = nn.Linear(16 * len(FEATURE_ORDER), len(LABELS))

    def forward(self, features):
        numeric, *categories = features.split([len(NUMERIC), *self.category_widths], dim=1)
        tokens = numeric.unsqueeze(-1) * self.numeric_weight + self.numeric_bias
        categorical = torch.stack([layer(value) for layer, value in zip(self.category, categories)], dim=1)
        return self.output(self.encoder(torch.cat((tokens, categorical), dim=1)).flatten(1))


def cnn(width):
    # Convolution spans the encoded feature vector; the input represents one observation.
    return nn.Sequential(
        nn.Unflatten(1, (1, width)),
        nn.Conv1d(1, 16, 3, padding=1), nn.GELU(),
        nn.Conv1d(16, 16, 3, padding=1), nn.GELU(),
        nn.AvgPool1d(2), nn.Flatten(), nn.Linear(16 * (width // 2), len(LABELS)),
    )


class ConvolutionalResidualBlock(nn.Module):
    def __init__(self):
        super().__init__()
        self.layers = nn.Sequential(
            nn.Conv1d(8, 8, kernel_size=3, padding=1), nn.GELU(),
            nn.Conv1d(8, 8, kernel_size=3, padding=1),
        )
        self.activation = nn.GELU()

    def forward(self, features):
        return self.activation(features + self.layers(features))


def convolutional_resnet(width):
    return nn.Sequential(
        nn.Unflatten(1, (1, width)),
        nn.Conv1d(1, 8, kernel_size=5, stride=2, padding=2), nn.GELU(),
        ConvolutionalResidualBlock(), ConvolutionalResidualBlock(),
        nn.AvgPool1d(2), nn.Flatten(), nn.Linear(8 * ((width + 1) // 4), len(LABELS)),
    )


def autoencoder(width):
    return nn.Sequential(
        nn.Linear(width, 64), nn.GELU(), nn.Linear(64, 12),
        nn.Linear(12, 64), nn.GELU(), nn.Linear(64, width),
    )


def tensor(transform, frame):
    return torch.from_numpy(transform.transform(frame).astype(np.float32, copy=False))


class Predictor:
    classes_ = np.asarray(LABELS)

    def __init__(self, transform, engine):
        self.transform = transform
        self.engine = engine

    @torch.no_grad()
    def predict_proba(self, frame):
        features = tensor(self.transform, frame)
        if isinstance(self.engine, nn.Module):
            return torch.cat([self.engine(batch).softmax(1) for batch in features.split(BATCH_SIZE)]).numpy()
        return self.engine.predict_proba(features.numpy())


def fit_torch(model, features, labels, epochs, weights=None, reconstruction=False):
    loader = DataLoader(TensorDataset(features, labels), batch_size=BATCH_SIZE, shuffle=True,
                        generator=torch.Generator().manual_seed(SEED))
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.002)
    class_weights = torch.tensor([weights[label] for label in LABELS], dtype=torch.float32) if weights else None
    loss = nn.MSELoss() if reconstruction else nn.CrossEntropyLoss(weight=class_weights)
    model.train()
    for _ in range(epochs):
        for inputs, targets in loader:
            optimizer.zero_grad()
            error = loss(model(inputs), inputs if reconstruction else targets)
            error.backward()
            optimizer.step()
    return model.eval()


def classifier(family, transform, fit, epochs, weights):
    torch.manual_seed(SEED)
    values = tensor(transform, fit[FEATURE_ORDER])
    labels = torch.from_numpy(pd.Categorical(fit["label"], categories=LABELS).codes.astype(np.int64))
    if family == "tabnet":
        from pytorch_tabnet.tab_model import TabNetClassifier

        model = TabNetClassifier(n_d=16, n_a=16, n_steps=3, seed=SEED, verbose=0, device_name="cpu")
        sample_weights = dict(enumerate(weights[label] for label in LABELS)) if weights else 0
        model.fit(values.numpy(), labels.numpy(), weights=sample_weights,
                  max_epochs=epochs, patience=0, batch_size=BATCH_SIZE, virtual_batch_size=256)
        return Predictor(transform, model)
    width = values.shape[1]
    if family == "feature_vector_cnn":
        model = cnn(width)
    elif family == "tabular_resnet":
        model = ResidualClassifier(width)
    elif family == "feature_vector_resnet":
        model = convolutional_resnet(width)
    else:
        widths = [len(category) for category in transform.named_transformers_["category"].categories_]
        model = FeatureAttention(widths)
    return Predictor(transform, fit_torch(model, values, labels, epochs, weights=weights))


def supervised_result(model, tune, check, historical):
    thresholds = tune_policy(model, tune)

    def summary(frame, cutoffs):
        def predict(classifier, features):
            return predict_scores(classifier.predict_proba(features), classifier.classes_, cutoffs)

        return profile(frame, model, predict)

    return {
        "thresholds": thresholds,
        "development_check_argmax": summary(check, (1.01, 1.01)),
        "historical_stress_argmax": summary(historical, (1.01, 1.01)),
        "development_check_thresholded": summary(check, thresholds) if thresholds else None,
        "historical_stress_thresholded": summary(historical, thresholds) if thresholds else None,
    }


@torch.no_grad()
def anomaly_scores(model, transform, features):
    values = tensor(transform, features)
    return torch.cat([(batch - model(batch)).square().mean(dim=1) for batch in values.split(BATCH_SIZE)]).numpy()


def anomaly_result(fit, tune, check, historical, epochs):
    torch.manual_seed(SEED)
    fit_normal = fit.loc[fit["label"].eq("normal"), FEATURE_ORDER]
    transform = preprocessor().fit(fit_normal)
    values = tensor(transform, fit_normal)
    start = perf_counter()
    model = fit_torch(autoencoder(values.shape[1]), values, torch.zeros(len(values)), epochs, reconstruction=True)
    training_seconds = perf_counter() - start
    tune_normal = tune.loc[tune["label"].eq("normal"), FEATURE_ORDER]
    scores = anomaly_scores(model, transform, tune_normal)
    allowance = int(FALSE_ALERT_BUDGET * len(scores))
    cutoff = float(np.sort(scores)[len(scores) - allowance - 1])

    def summary(frame):
        features = frame[FEATURE_ORDER]
        score = anomaly_scores(model, transform, features)
        detected = score > cutoff
        positive = frame["label"].ne("normal").to_numpy()
        false_alerts = int((detected & ~positive).sum())
        normal_count = int((~positive).sum())
        elapsed = []
        for index in np.linspace(0, len(frame) - 1, num=80, dtype=int):
            start = perf_counter()
            anomaly_scores(model, transform, features.iloc[[index]])
            elapsed.append((perf_counter() - start) * 1000)
        return {
            "rows": len(frame),
            "false_alert_count": false_alerts,
            "false_positive_rate": false_alerts / normal_count,
            "false_alerts_per_10000_normal": false_alerts * 10000 / normal_count,
            "accuracy": accuracy_score(positive, detected),
            "macro_f1": f1_score(positive, detected, average="macro", zero_division=0),
            "attack_precision": precision_score(positive, detected, zero_division=0),
            "attack_recall": recall_score(positive, detected, zero_division=0),
            "average_precision": average_precision_score(positive, score),
            "roc_auc": roc_auc_score(positive, score),
            "binary_confusion_matrix": [
                [normal_count - false_alerts, false_alerts],
                [int((~detected & positive).sum()), int((detected & positive).sum())],
            ],
            "detection_by_attack_class": {
                label: {"support": int(frame["label"].eq(label).sum()),
                        "detected": int(detected[frame["label"].eq(label)].sum()),
                        "detection_rate": float(detected[frame["label"].eq(label)].mean())}
                for label in LABELS[1:]
            },
            "single_row_p95_ms": float(np.percentile(elapsed, 95)),
        }

    return {"training_seconds": training_seconds,
            "training_normal_rows": len(fit_normal), "threshold_tuning_normal_rows": len(tune_normal),
            "threshold_tuning_false_alerts": int((scores > cutoff).sum()), "threshold": cutoff,
            "development_check": summary(check), "historical_stress": summary(historical)}


def evaluate(families, epochs, threads, scores_output, weights):
    torch.set_num_threads(threads)
    torch.use_deterministic_algorithms(True)
    train = load("KDDTrain+.txt")
    historical = load("KDDTest+.txt")
    parts = slices(train)
    fit, tune, check = (parts[name] for name in ("fit", "threshold_tuning", "development_check"))
    matches = pd.MultiIndex.from_frame(historical[FEATURE_ORDER]).isin(pd.MultiIndex.from_frame(train[FEATURE_ORDER]))
    historical = historical.loc[~matches]
    transform = preprocessor().fit(fit[FEATURE_ORDER])
    results = {}
    best = None
    for family in SUPERVISED:
        if family in families:
            print(f"Training {family}", flush=True)
            start = perf_counter()
            model = classifier(family, transform, fit, epochs, weights)
            training_seconds = perf_counter() - start
            results[family] = supervised_result(model, tune, check, historical)
            results[family]["training_seconds"] = training_seconds
            results[family]["cumulative_peak_process_rss_bytes"] = peak_memory()
            if scores_output:
                thresholds = results[family]["thresholds"]
                tune_scores = model.predict_proba(tune[FEATURE_ORDER])
                selected = predict_scores(tune_scores, model.classes_, thresholds or (1.01, 1.01))
                tuned = metrics(tune["label"], selected)
                recalls = [tuned["per_class"][label]["recall"] for label in RARE]
                rank = (thresholds is not None, min(recalls), sum(recalls), tuned["macro_f1"])
                if best is None or rank > best[0]:
                    best = (rank, family, model, tune_scores)
    if "normal_autoencoder" in families:
        print("Training normal_autoencoder", flush=True)
        results["normal_autoencoder"] = anomaly_result(fit, tune, check, historical, epochs)
        results["normal_autoencoder"]["cumulative_peak_process_rss_bytes"] = peak_memory()
    if scores_output:
        _, winner, selected_model, tune_scores = best
        with scores_output.open("xb") as output:
            np.savez_compressed(output, model=winner, labels=LABELS, tune_scores=tune_scores,
                                check_scores=selected_model.predict_proba(check[FEATURE_ORDER]),
                                tune_rows=tune.index.to_numpy(), check_rows=check.index.to_numpy())
    return {
        "scope": "Historical diagnostic benchmark using single-observation features",
        "neural_blend_candidate_selected_on_tuning": best[1] if best else None,
        "dataset_sha256": EXPECTED,
        "torch": torch.__version__,
        "pytorch_tabnet": version("pytorch-tabnet") if "tabnet" in families else None,
        "scikit_learn": sklearn.__version__,
        "seed": SEED,
        "epochs": epochs,
        "threads": threads,
        "batch_size": BATCH_SIZE,
        "supervised_weights": weights,
        "weight_application": (
            "Weighted sampling for TabNet; weighted cross-entropy for other classifiers" if weights else "None"
        ),
        "score_calibration": "None; rare-class thresholds tuned on development rows",
        "preprocessing": "Fit-only log1p and standardization; fit-only one-hot encoding with ignored unknown categories",
        "split_counts": {name: frame["label"].value_counts().to_dict() for name, frame in parts.items()},
        "historical_rows_excluded_for_exact_development_match": int(matches.sum()),
        "historical_stress_counts": historical["label"].value_counts().to_dict(),
        "provisional_max_false_alerts_per_10000_normal": FALSE_ALERT_BUDGET * 10000,
        "temporal_models": "Deferred pending ordered observations with group IDs, timestamps and labels",
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scores", type=Path, help="Export tuning-selected neural probabilities for blending.")
    parser.add_argument("--family", choices=FAMILIES, action="append")
    parser.add_argument("--unweighted", action="store_true", help="Train without supervised class weighting.")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--threads", type=int, default=4)
    options = parser.parse_args()
    if options.output.exists() or options.epochs < 1 or options.threads < 1:
        parser.error("Choose a new output path and positive epoch and thread counts.")
    families = options.family or DEFAULT_FAMILIES
    if options.scores and (options.scores.exists() or not set(families).intersection(SUPERVISED)):
        parser.error("Choose a new scores path and at least one supervised family.")
    weights = None if options.unweighted else WEIGHTS
    results = evaluate(families, options.epochs, options.threads, options.scores, weights)
    with options.output.open("x", encoding="utf-8") as output:
        json.dump(results, output, indent=2, allow_nan=False)
        output.write("\n")

