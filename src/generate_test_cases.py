import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

BASE = Path(__file__).parent.parent

MODEL_PATH = BASE / "models" / "threat_detector_rf.pkl"
FEATURE_ORDER_PATH = BASE / "models" / "feature_order.json"
CONFIG_PATH = BASE / "models" / "preprocessing_config.json"
ENC_PROTOCOL_PATH = BASE / "models" / "label_encoder_protocol.pkl"
ENC_SERVICE_PATH = BASE / "models" / "label_encoder_service.pkl"
ENC_FLAG_PATH = BASE / "models" / "label_encoder_flag.pkl"

DATA_FILES = [
    "KDDTrain+Multi.csv",
    "KDDTest+Multi.csv",
    "KDDTest-21.csv",
    "KDDTrain+.txt",
    "KDDTest+.txt",
]

TARGET_CLASSES = ["normal", "DoS", "Probe", "R2L", "U2R"]
MIN_CONFIDENCE = {"normal": 0.99, "DoS": 0.99, "Probe": 0.95, "R2L": 0.85, "U2R": 0.80}
MAX_SEARCH = {"normal": 20, "DoS": 20, "Probe": 100, "R2L": 500, "U2R": 1000}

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
    "mailbomb": "DoS",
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
    "DoS": "DoS",
    "Probe": "Probe",
    "R2L": "R2L",
    "U2R": "U2R",
}

RATE_COLS = {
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


def load_feature_order() -> list[str]:
    return json.loads(FEATURE_ORDER_PATH.read_text(encoding="utf-8"))


def load_dataset(path: Path, feature_order: list[str]) -> pd.DataFrame | None:
    if not path.exists():
        return None

    if path.suffix == ".txt":
        df = pd.read_csv(path, header=None)
        if df.shape[1] < len(feature_order) + 1:
            return None
        columns = list(feature_order) + ["label"]
        df = df.iloc[:, : len(columns)]
        df.columns = columns
        return df

    try:
        return pd.read_csv(path)
    except Exception:
        return None


def resolve_label_column(frame: pd.DataFrame) -> str:
    for name in ["label", "attack_type", "class", "xAttack"]:
        if name in frame.columns:
            return name
    return frame.columns[-1]


def build_features(row: pd.Series, feature_order: list[str]) -> list[float]:
    features = []
    for idx, col in enumerate(feature_order):
        if col in row:
            val = row[col]
        else:
            val = row.iloc[idx]
        features.append(float(val))
    return features


def valid_rates(feature_order: list[str], features: list[float]) -> bool:
    for col, val in zip(feature_order, features):
        if col in RATE_COLS and not (0.0 <= float(val) <= 1.0):
            return False
    return True


def main() -> None:
    model = joblib.load(MODEL_PATH)
    feature_order = load_feature_order()
    _ = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))

    enc_protocol = joblib.load(ENC_PROTOCOL_PATH)
    enc_service = joblib.load(ENC_SERVICE_PATH)
    enc_flag = joblib.load(ENC_FLAG_PATH)

    print("Encoders loaded")
    print("protocol classes:", list(enc_protocol.classes_))
    print("flag classes:", list(enc_flag.classes_))

    datasets: list[tuple[str, pd.DataFrame]] = []
    for fname in DATA_FILES:
        fpath = BASE / "data" / fname
        df = load_dataset(fpath, feature_order)
        if df is not None:
            datasets.append((fname, df))
            print(f"Loaded {fname}: {df.shape}")
        else:
            print(f"Could not load {fname}")

    if not datasets:
        print("ERROR: No dataset found in data/ folder")
        raise SystemExit(1)

    test_cases: dict[str, list[dict[str, object]]] = {}

    for target_class in TARGET_CLASSES:
        print(f"\nSearching for {target_class} rows...")
        found_cases: list[dict[str, object]] = []

        for fname, df in datasets:
            if len(found_cases) >= 3:
                break

            label_col = resolve_label_column(df)
            matching = [k for k, v in LABEL_MAP.items() if v == target_class]
            mask = df[label_col].isin(matching) | (df[label_col] == target_class)
            subset = df[mask].sample(frac=1, random_state=42).reset_index(drop=True)
            print(f"  {fname}: {len(subset)} {target_class} rows")

            max_search = MAX_SEARCH[target_class]
            min_conf = MIN_CONFIDENCE[target_class]

            for idx in range(min(max_search, len(subset))):
                if len(found_cases) >= 3:
                    break
                row = subset.iloc[idx]
                try:
                    features = build_features(row, feature_order)
                    if not valid_rates(feature_order, features):
                        continue

                    X = np.array(features).reshape(1, -1)
                    pred = model.predict(X)[0]
                    conf = float(model.predict_proba(X)[0].max())
                    all_probs = dict(
                        zip(
                            [str(c) for c in model.classes_],
                            [round(float(p), 4) for p in model.predict_proba(X)[0]],
                        )
                    )

                    if pred == target_class and conf >= min_conf:
                        proto_int = int(features[feature_order.index("protocol_type")])
                        svc_int = int(features[feature_order.index("service")])
                        flag_int = int(features[feature_order.index("flag")])

                        proto_str = (
                            enc_protocol.classes_[proto_int]
                            if proto_int < len(enc_protocol.classes_)
                            else "unknown"
                        )
                        svc_str = (
                            enc_service.classes_[svc_int]
                            if svc_int < len(enc_service.classes_)
                            else "unknown"
                        )
                        flag_str = (
                            enc_flag.classes_[flag_int]
                            if flag_int < len(enc_flag.classes_)
                            else "unknown"
                        )

                        case = {
                            "features": {col: float(row[col]) for col in feature_order},
                            "predicted": pred,
                            "confidence": round(conf, 4),
                            "confidence_pct": round(conf * 100, 1),
                            "all_probabilities": all_probs,
                            "decoded": {
                                "protocol": proto_str,
                                "service": svc_str,
                                "flag": flag_str,
                            },
                            "source": fname,
                            "row_index": idx,
                        }
                        found_cases.append(case)
                        print(
                            f"  [FOUND {len(found_cases)}/3] "
                            f"Row {idx}: {pred} @ {conf:.4f} "
                            f"({proto_str}/{svc_str}/{flag_str})"
                        )
                except Exception:
                    continue

        if found_cases:
            test_cases[target_class] = found_cases
            print(f"  TOTAL: {len(found_cases)} verified {target_class} cases")
        else:
            print(f"  WARNING: No verified cases found for {target_class}")

    output_path = BASE / "data" / "test_cases.json"
    output_path.write_text(json.dumps(test_cases, indent=2), encoding="utf-8")

    print("\n" + "=" * 60)
    print("VERIFIED TEST CASES SUMMARY")
    print("=" * 60)
    for cls, cases in test_cases.items():
        confs = [c["confidence_pct"] for c in cases]
        print(
            f"{cls:8s}: {len(cases)} cases | "
            f"confidence: {min(confs):.1f}% - {max(confs):.1f}%"
        )
        for i, c in enumerate(cases):
            decoded = c["decoded"]
            print(
                f"  Case {i + 1}: {c['confidence_pct']}% | "
                f"{decoded['protocol']}/{decoded['service']}/{decoded['flag']}"
            )

    print(f"\nSaved to: {output_path}")
    print("\nNow run: python src/deploy.py")


if __name__ == "__main__":
    main()
