import json
from pathlib import Path

import joblib
import numpy as np

BASE = Path(__file__).parent.parent

MODEL_PATH = BASE / "models" / "threat_detector_rf.pkl"
FEATURE_ORDER_PATH = BASE / "models" / "feature_order.json"
ENC_PROTOCOL_PATH = BASE / "models" / "label_encoder_protocol.pkl"
ENC_SERVICE_PATH = BASE / "models" / "label_encoder_service.pkl"
ENC_FLAG_PATH = BASE / "models" / "label_encoder_flag.pkl"

ATTACK_SAMPLES_PATH = BASE / "data" / "attack_samples.json"
VERIFIED_SAMPLES_PATH = BASE / "data" / "verified_samples.json"

model = joblib.load(MODEL_PATH)
enc_p = joblib.load(ENC_PROTOCOL_PATH)
enc_s = joblib.load(ENC_SERVICE_PATH)
enc_f = joblib.load(ENC_FLAG_PATH)
FEATURE_ORDER = json.loads(FEATURE_ORDER_PATH.read_text(encoding="utf-8"))

proto = {c: i for i, c in enumerate(enc_p.classes_)}
svc = {c: i for i, c in enumerate(enc_s.classes_)}
flag = {c: i for i, c in enumerate(enc_f.classes_)}

print("Protocol mapping:", proto)
print("Flag mapping:", flag)
print("FTP index:", svc.get("ftp", "NOT FOUND"))
print("telnet index:", svc.get("telnet", "NOT FOUND"))
print("http index:", svc.get("http", "NOT FOUND"))
print("ecr_i index:", svc.get("ecr_i", "NOT FOUND"))
print("eco_i index:", svc.get("eco_i", "NOT FOUND"))
print("private index:", svc.get("private", "NOT FOUND"))


def make_sample(**kwargs):
    base = {col: 0.0 for col in FEATURE_ORDER}
    base.update(kwargs)
    return base


ATTACK_SAMPLES = {
    "DoS": make_sample(
        protocol_type=proto.get("icmp", 0),
        service=svc.get("ecr_i", svc.get("eco_i", 19)),
        flag=flag.get("SF", 10),
        src_bytes=1032,
        dst_bytes=0,
        count=511,
        srv_count=511,
        serror_rate=0.0,
        srv_serror_rate=0.0,
        same_srv_rate=1.0,
        dst_host_count=255,
        dst_host_srv_count=255,
        dst_host_same_srv_rate=1.0,
        dst_host_same_src_port_rate=1.0,
    ),
    "Probe": make_sample(
        protocol_type=proto.get("icmp", 0),
        service=svc.get("eco_i", svc.get("ecr_i", 14)),
        flag=flag.get("SF", 10),
        src_bytes=8,
        dst_bytes=0,
        count=1,
        srv_count=1,
        same_srv_rate=1.0,
        dst_host_count=255,
        dst_host_srv_count=1,
        dst_host_same_srv_rate=0.0,
        dst_host_diff_srv_rate=0.06,
    ),
    "R2L": make_sample(
        protocol_type=proto.get("tcp", 1),
        service=svc.get("ftp", svc.get("ftp_data", 18)),
        flag=flag.get("SF", 10),
        src_bytes=233,
        dst_bytes=1337,
        duration=1,
        num_failed_logins=5,
        logged_in=0,
        count=6,
        srv_count=6,
        same_srv_rate=1.0,
        dst_host_count=255,
        dst_host_srv_count=255,
        dst_host_same_srv_rate=1.0,
    ),
    "U2R": make_sample(
        protocol_type=proto.get("tcp", 1),
        service=svc.get("telnet", svc.get("http", 20)),
        flag=flag.get("SF", 10),
        src_bytes=1731,
        dst_bytes=2736,
        hot=12,
        logged_in=1,
        num_compromised=7,
        root_shell=1,
        su_attempted=1,
        num_root=3,
        num_file_creations=2,
        num_shells=2,
        count=1,
        srv_count=1,
        same_srv_rate=1.0,
        dst_host_count=1,
        dst_host_srv_count=1,
        dst_host_same_srv_rate=1.0,
        dst_host_same_src_port_rate=1.0,
    ),
    "normal": make_sample(
        protocol_type=proto.get("tcp", 1),
        service=svc.get("http", 20),
        flag=flag.get("SF", 10),
        src_bytes=215,
        dst_bytes=45076,
        hot=1,
        logged_in=1,
        count=1,
        srv_count=1,
        same_srv_rate=1.0,
        dst_host_count=9,
        dst_host_srv_count=9,
        dst_host_same_srv_rate=1.0,
        dst_host_same_src_port_rate=0.11,
    ),
}

print("\n=== TESTING GENERATED SAMPLES ===")
results = {}
for cls, sample in ATTACK_SAMPLES.items():
    features = [float(sample[col]) for col in FEATURE_ORDER]
    X = np.array(features).reshape(1, -1)
    pred = model.predict(X)[0]
    conf = float(model.predict_proba(X)[0].max())
    status = "PASS" if pred == cls else f"FAIL (got {pred})"
    print(f"{cls:8s}: {status} @ {conf * 100:.1f}%")
    results[cls] = {"sample": sample, "predicted": pred, "confidence": round(conf, 4)}

verified = json.loads(VERIFIED_SAMPLES_PATH.read_text(encoding="utf-8"))
for cls, result in results.items():
    if result["predicted"] != cls and cls in verified:
        print(f"Using verified fallback for {cls}")
        sample = verified[cls]["features"]
        features = [float(sample[col]) for col in FEATURE_ORDER]
        X = np.array(features).reshape(1, -1)
        pred = model.predict(X)[0]
        conf = float(model.predict_proba(X)[0].max())
        result["sample"] = sample
        result["predicted"] = pred
        result["confidence"] = round(conf, 4)
        print(f"  {cls}: {pred} @ {conf * 100:.1f}%")

ATTACK_SAMPLES_PATH.write_text(
    json.dumps({key: value["sample"] for key, value in results.items()}, indent=2),
    encoding="utf-8",
)

print(f"\nSaved to {ATTACK_SAMPLES_PATH}")
