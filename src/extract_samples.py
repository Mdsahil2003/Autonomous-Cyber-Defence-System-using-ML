from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = PROJECT_ROOT / "data" / "KDDTrain+Multi.csv"
FEATURE_ORDER_PATH = PROJECT_ROOT / "models" / "feature_order.json"
MODEL_PATH = PROJECT_ROOT / "models" / "threat_detector_rf.pkl"
ENC_PROTOCOL_PATH = PROJECT_ROOT / "models" / "label_encoder_protocol.pkl"
ENC_SERVICE_PATH = PROJECT_ROOT / "models" / "label_encoder_service.pkl"
ENC_FLAG_PATH = PROJECT_ROOT / "models" / "label_encoder_flag.pkl"
LABEL_MAPPING_PATH = PROJECT_ROOT / "data" / "label_mapping.json"
OUTPUT_PATH = PROJECT_ROOT / "data" / "verified_samples.json"

TARGET_CLASSES = ["normal", "DoS", "Probe", "R2L", "U2R"]

MAX_SEARCH = {
    "normal": 10,
    "DoS": 10,
    "Probe": 50,
    "R2L": 200,
    "U2R": 500,
}

MIN_CONFIDENCE = {
    "normal": 0.95,
    "DoS": 0.95,
    "Probe": 0.90,
    "R2L": 0.80,
    "U2R": 0.75,
}

LABEL_MAP = {
    "normal": "normal",
    "neptune": "DoS",
    "back": "DoS",
    "land": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "apache2": "DoS",
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "DoS": "DoS",
    "Probe": "Probe",
    "R2L": "R2L",
    "U2R": "U2R",
}


def resolve_label_column(frame: pd.DataFrame) -> str:
    candidates = ["label", "attack_type", "class", "xAttack"]
    for name in candidates:
        if name in frame.columns:
            return name
    return frame.columns[-1]


def load_label_mapping() -> Dict[int, str]:
    if not LABEL_MAPPING_PATH.exists():
        return {}
    mapping = json.loads(LABEL_MAPPING_PATH.read_text(encoding="utf-8"))
    if isinstance(mapping, list):
        return {idx: str(label) for idx, label in enumerate(mapping)}
    if isinstance(mapping, dict):
        return {int(idx): str(label) for idx, label in mapping.items()}
    return {}


def normalize_label(value: object, index_map: Dict[int, str]) -> Optional[str]:
    if isinstance(value, (int, np.integer)):
        return index_map.get(int(value))
    if isinstance(value, float) and value.is_integer():
        return index_map.get(int(value))
    if value is None:
        return None
    text = str(value).strip()
    if text.isdigit() and int(text) in index_map:
        return index_map[int(text)]
    return text


def build_features(row: pd.Series, feature_order: List[str]) -> List[float]:
    return [float(row[col]) for col in feature_order]


RATE_COLUMNS = {
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
}


def main() -> None:
    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Missing {DATA_PATH}. Run src/preprocess.py first.")

    df = pd.read_csv(DATA_PATH)
    label_col = resolve_label_column(df)

    print("Columns:", df.columns.tolist())
    print("Shape:", df.shape)
    print("Label column:", label_col)
    print("Label values (sample):", df[label_col].head(5).tolist())

    model = joblib.load(MODEL_PATH)
    feature_order = json.loads(FEATURE_ORDER_PATH.read_text(encoding="utf-8"))

    enc_protocol = joblib.load(ENC_PROTOCOL_PATH)
    enc_service = joblib.load(ENC_SERVICE_PATH)
    enc_flag = joblib.load(ENC_FLAG_PATH)

    print("Model classes:", model.classes_)
    print("Model n_features:", model.n_features_in_)
    print("Feature order (first 5):", feature_order[:5])
    print("protocol_type classes:", list(enc_protocol.classes_))
    print("flag classes:", list(enc_flag.classes_))
    print("service classes (first 10):", list(enc_service.classes_[:10]))

    label_index_map = load_label_mapping()
    unique_labels = df[label_col].unique()
    print("All unique labels:", unique_labels)

    verified_samples: Dict[str, Dict[str, object]] = {}

    for target_class in TARGET_CLASSES:
        max_search = MAX_SEARCH.get(target_class, 50)
        min_conf = MIN_CONFIDENCE.get(target_class, 0.80)

        matching_labels = [k for k, v in LABEL_MAP.items() if v == target_class]
        matches = []
        for value in unique_labels:
            normalized = normalize_label(value, label_index_map)
            if normalized in matching_labels or normalized == target_class:
                matches.append(value)

        subset = df[df[label_col].isin(matches)] if matches else pd.DataFrame()
        if subset.empty:
            print(f"[WARN] No rows found for {target_class}")
            continue

        subset = subset.sample(frac=1, random_state=42)
        print(f"\n{target_class}: {len(subset)} rows available")

        best_pred = None
        best_conf = 0.0
        best_row = None
        limit = min(max_search, len(subset))

        for idx in range(limit):
            row = subset.iloc[idx]
            try:
                features = build_features(row, feature_order)
                invalid_rate = False
                for col, val in zip(feature_order, features):
                    if col in RATE_COLUMNS and not (0.0 <= float(val) <= 1.0):
                        invalid_rate = True
                        break
                if invalid_rate:
                    continue

                X = np.array(features).reshape(1, -1)
                pred = model.predict(X)[0]
                conf = float(model.predict_proba(X)[0].max())

                if pred == target_class and conf > best_conf:
                    best_conf = conf
                    best_pred = pred
                    best_row = row
                    if conf >= 0.95:
                        break
            except Exception as exc:
                print(f"  Row {idx} error: {exc}")
                continue

        if best_row is None or best_conf < min_conf:
            print(f"  [FAIL] No good row found for {target_class}")
            continue

        print(
            f"  [BEST] {target_class}: predicts '{best_pred}' @ {best_conf:.4f} (row {best_row.name})"
        )

        sample_dict = {col: float(best_row[col]) for col in feature_order}
        try:
            proto_int = int(best_row["protocol_type"])
            svc_int = int(best_row["service"])
            flag_int = int(best_row["flag"])
            sample_dict["protocol_type_str"] = enc_protocol.classes_[proto_int]
            sample_dict["service_str"] = enc_service.classes_[svc_int]
            sample_dict["flag_str"] = enc_flag.classes_[flag_int]
        except Exception:
            pass

        verified_samples[target_class] = {
            "features": sample_dict,
            "predicted": best_pred,
            "confidence": round(best_conf, 4),
            "source_row_index": int(best_row.name),
        }

    OUTPUT_PATH.write_text(json.dumps(verified_samples, indent=2), encoding="utf-8")
    print("\n=== VERIFIED SAMPLES SAVED ===")
    for cls, info in verified_samples.items():
        print(f"  {cls:8s} → predicted={info['predicted']}, confidence={info['confidence']}")

    print("\nNext: restart Flask (python src/deploy.py)")
    print("Then open http://127.0.0.1:5000/debug/predict")


if __name__ == "__main__":
    main()
