"""
Preprocessing pipeline for NSL-KDD dataset.
Saves:
  models/label_encoder_protocol.pkl
  models/label_encoder_service.pkl
  models/label_encoder_flag.pkl
  models/feature_order.json
  models/preprocessing_config.json
"""

from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from scipy.io import arff
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
MODEL_DIR = PROJECT_ROOT / "models"

TXT_CANDIDATES = [
    DATA_DIR / "KDDTrain+.txt",
    DATA_DIR / "nsl-kdd" / "KDDTrain+.txt",
]
ARFF_CANDIDATES = [
    DATA_DIR / "KDDTrain+.arff",
    DATA_DIR / "nsl-kdd" / "KDDTrain+.arff",
]

OUTPUT_PATH = DATA_DIR / "KDDTrain+Multi.csv"
LABEL_MAPPING_PATH = DATA_DIR / "label_mapping.json"
FEATURE_MAPPING_PATH = DATA_DIR / "feature_mappings.json"

ENCODER_PROTOCOL_PATH = MODEL_DIR / "label_encoder_protocol.pkl"
ENCODER_SERVICE_PATH = MODEL_DIR / "label_encoder_service.pkl"
ENCODER_FLAG_PATH = MODEL_DIR / "label_encoder_flag.pkl"
FEATURE_ORDER_PATH = MODEL_DIR / "feature_order.json"
PREPROCESS_CONFIG_PATH = MODEL_DIR / "preprocessing_config.json"


FEATURE_ORDER = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]

LABEL_MAP = {
    "normal": "normal",
    "neptune": "DoS",
    "back": "DoS",
    "land": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "apache2": "DoS",
    "udpstorm": "DoS",
    "processtable": "DoS",
    "worm": "DoS",
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "mscan": "Probe",
    "saint": "Probe",
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "spy": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "sendmail": "R2L",
    "named": "R2L",
    "snmpgetattack": "R2L",
    "snmpguess": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "httptunnel": "R2L",
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "ps": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R",
    "mailbomb": "U2R",
}


def _load_arff(filepath: Path) -> pd.DataFrame:
    data, meta = arff.loadarff(filepath)
    df = pd.DataFrame(data)
    return df.map(lambda x: x.decode() if isinstance(x, bytes) else x)


def _load_txt_with_schema(txt_path: Path, arff_path: Path) -> pd.DataFrame:
    data, meta = arff.loadarff(arff_path)
    columns = list(meta.names()) + ["difficulty"]
    df = pd.read_csv(txt_path, header=None, names=columns)
    return df.drop(columns=["difficulty"])


def _load_raw_data() -> pd.DataFrame:
    txt_path = next((path for path in TXT_CANDIDATES if path.exists()), None)
    if txt_path:
        arff_path = next((path for path in ARFF_CANDIDATES if path.exists()), None)
        if not arff_path:
            raise FileNotFoundError("TXT data found but ARFF schema missing.")
        return _load_txt_with_schema(txt_path, arff_path)

    arff_path = next((path for path in ARFF_CANDIDATES if path.exists()), None)
    if not arff_path:
        raise FileNotFoundError("No NSL-KDD data found in data/ directory.")
    return _load_arff(arff_path)


def _map_labels(series: pd.Series) -> pd.Series:
    mapped = series.astype(str).str.strip().str.lower().map(LABEL_MAP)
    return mapped.fillna("normal")


def _fit_encoders(df: pd.DataFrame) -> dict:
    encoders = {}
    for col in CATEGORICAL_COLS:
        encoder = LabelEncoder()
        df[col] = encoder.fit_transform(df[col].astype(str))
        encoders[col] = encoder
    return encoders


def _save_artifacts(encoders: dict) -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(encoders["protocol_type"], ENCODER_PROTOCOL_PATH)
    joblib.dump(encoders["service"], ENCODER_SERVICE_PATH)
    joblib.dump(encoders["flag"], ENCODER_FLAG_PATH)
    FEATURE_ORDER_PATH.write_text(json.dumps(FEATURE_ORDER, indent=2), encoding="utf-8")
    config = {
        "scaler": False,
        "label_encoded_cols": CATEGORICAL_COLS,
        "classes": ["DoS", "Probe", "R2L", "U2R", "normal"],
        "model_version": "v5.0",
        "features_required": len(FEATURE_ORDER),
    }
    PREPROCESS_CONFIG_PATH.write_text(json.dumps(config, indent=2), encoding="utf-8")


def load_and_preprocess():
    df = _load_raw_data()
    label_col = "class" if "class" in df.columns else "label"
    df[label_col] = _map_labels(df[label_col])

    df = df[FEATURE_ORDER + [label_col]].copy()
    encoders = _fit_encoders(df)
    df[FEATURE_ORDER] = df[FEATURE_ORDER].apply(pd.to_numeric, errors="coerce")
    if df[FEATURE_ORDER].isna().any().any():
        raise ValueError("Non-numeric values found in feature columns after encoding.")

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"Saved preprocessed data to {OUTPUT_PATH}")

    LABEL_MAPPING_PATH.write_text(
        json.dumps(sorted(df[label_col].unique().tolist()), indent=2),
        encoding="utf-8",
    )
    FEATURE_MAPPING_PATH.write_text(
        json.dumps({col: encoders[col].classes_.tolist() for col in CATEGORICAL_COLS}, indent=2),
        encoding="utf-8",
    )
    _save_artifacts(encoders)

    X = df[FEATURE_ORDER]
    y = df[label_col]
    return train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)


def _safe_encode(encoder: LabelEncoder, value):
    if isinstance(value, (int, float, np.integer, np.floating)):
        return int(value)
    return int(encoder.transform([str(value)])[0])


def transform_single(record: dict) -> list:
    if not isinstance(record, dict):
        raise ValueError("Record must be a dict with feature values.")
    missing = [f for f in FEATURE_ORDER if f not in record]
    if missing:
        raise ValueError(f"Missing fields: {missing}")

    enc_protocol = joblib.load(ENCODER_PROTOCOL_PATH)
    enc_service = joblib.load(ENCODER_SERVICE_PATH)
    enc_flag = joblib.load(ENCODER_FLAG_PATH)

    features = []
    for col in FEATURE_ORDER:
        value = record[col]
        if col == "protocol_type":
            features.append(_safe_encode(enc_protocol, value))
        elif col == "service":
            features.append(_safe_encode(enc_service, value))
        elif col == "flag":
            features.append(_safe_encode(enc_flag, value))
        else:
            features.append(float(value))
    if len(features) != len(FEATURE_ORDER):
        raise ValueError("Feature vector length mismatch.")
    return features


if __name__ == "__main__":
    load_and_preprocess()
