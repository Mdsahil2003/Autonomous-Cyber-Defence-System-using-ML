import json

import joblib
import numpy as np
from sklearn.preprocessing import LabelEncoder


model = joblib.load("models/threat_detector_rf.pkl")
print("Model classes:", model.classes_)
print("Model n_features:", model.n_features_in_)
print("Model type:", type(model))

PROTOCOL_CLASSES = ["icmp", "tcp", "udp"]

SERVICE_CLASSES = sorted(
    [
        "aol",
        "auth",
        "bgp",
        "courier",
        "csnet_ns",
        "ctf",
        "daytime",
        "discard",
        "domain",
        "domain_u",
        "echo",
        "eco_i",
        "ecr_i",
        "efs",
        "exec",
        "finger",
        "ftp",
        "ftp_data",
        "gopher",
        "harvest",
        "hostnames",
        "http",
        "http_2784",
        "http_443",
        "http_8001",
        "imap4",
        "IRC",
        "iso_tsap",
        "klogin",
        "kshell",
        "land",
        "ldap",
        "link",
        "login",
        "mtp",
        "name",
        "netbios_dgm",
        "netbios_ns",
        "netbios_ssn",
        "netstat",
        "nnsp",
        "nntp",
        "ntp_u",
        "other",
        "pm_dump",
        "pop_2",
        "pop_3",
        "printer",
        "private",
        "red_i",
        "rje",
        "remote_job",
        "shell",
        "smtp",
        "sql_net",
        "ssh",
        "sunrpc",
        "supdup",
        "systat",
        "telnet",
        "tftp_u",
        "tim_i",
        "time",
        "urh_i",
        "urp_i",
        "uucp",
        "uucp_path",
        "vmnet",
        "whois",
        "X11",
        "Z39_50",
    ]
)

FLAG_CLASSES = sorted(["OTH", "REJ", "RSTO", "RSTOS0", "RSTR", "RSTRH", "S0", "S1", "S2", "S3", "SF", "SH"])

enc_protocol = LabelEncoder()
enc_protocol.classes_ = np.array(PROTOCOL_CLASSES)
joblib.dump(enc_protocol, "models/label_encoder_protocol.pkl")
print("protocol_type encoding:", {c: i for i, c in enumerate(PROTOCOL_CLASSES)})

enc_service = LabelEncoder()
enc_service.classes_ = np.array(SERVICE_CLASSES)
joblib.dump(enc_service, "models/label_encoder_service.pkl")
print("Saved service encoder with", len(SERVICE_CLASSES), "classes")

enc_flag = LabelEncoder()
enc_flag.classes_ = np.array(FLAG_CLASSES)
joblib.dump(enc_flag, "models/label_encoder_flag.pkl")
print("flag encoding:", {c: i for i, c in enumerate(FLAG_CLASSES)})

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

assert len(FEATURE_ORDER) == 41

with open("models/feature_order.json", "w", encoding="utf-8") as handle:
    json.dump(FEATURE_ORDER, handle)

config = {
    "model_version": "v4.2",
    "features_required": 41,
    "scaler": False,
    "label_encoded_cols": ["protocol_type", "service", "flag"],
    "classes": [int(value) if isinstance(value, (np.integer,)) else value for value in model.classes_],
    "protocol_encoding": {c: i for i, c in enumerate(PROTOCOL_CLASSES)},
    "flag_encoding": {c: i for i, c in enumerate(FLAG_CLASSES)},
}
with open("models/preprocessing_config.json", "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)

print("\n[OK] All encoder files saved. Now test prediction:")

dos_sample = [
    0,
    0,
    19,
    9,
    491,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    511,
    511,
    1.0,
    1.0,
    0.0,
    0.0,
    1.0,
    0.0,
    0.0,
    255,
    255,
    1.0,
    0.0,
    1.0,
    0.0,
    1.0,
    1.0,
    0.0,
    0.0,
]
result = model.predict([dos_sample])
proba = model.predict_proba([dos_sample])
print(f"DoS sample -> Predicted: {result[0]}, Confidence: {proba.max():.4f}")

normal_sample = [
    0,
    1,
    20,
    9,
    215,
    45076,
    0,
    0,
    0,
    1,
    0,
    1,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    1,
    1,
    0.0,
    0.0,
    0.0,
    0.0,
    1.0,
    0.0,
    0.0,
    9,
    9,
    1.0,
    0.0,
    0.11,
    0.0,
    0.0,
    0.0,
    0.0,
    0.0,
]
result2 = model.predict([normal_sample])
proba2 = model.predict_proba([normal_sample])
print(f"Normal sample -> Predicted: {result2[0]}, Confidence: {proba2.max():.4f}")

print("\n[NOTE] If DoS predicted as 'normal', the model needs retraining.")
print("Run: python src/train.py")
