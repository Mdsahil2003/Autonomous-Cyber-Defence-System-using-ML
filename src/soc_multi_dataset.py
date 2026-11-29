"""Audit sanitized, hash-pinned network feature tables and compare grouped models."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit
from threadpoolctl import threadpool_limits

from soc_benchmark import EXPECTED, FEATURE_ORDER, LABEL_MAP, ROOT, load

SHARED = ("duration_seconds", "forward_packets", "reverse_packets")
FAMILIES = ("normal", "DoS", "Probe")
# Source-specific labels are retained. Only explicitly reviewed equivalents enter the shared task.
CIC_COMMON = dict.fromkeys(("dos hulk", "dos goldeneye", "dos slowloris", "dos slowhttptest",
                            "dos-hulk", "dos-goldeneye", "dos-slowloris", "dos-slowhttptest",
                            "ddos", "ddos attacks-loic-http", "ddos attack-loic-udp", "ddos attack-hoic"), "DoS")
CIC_2017 = {**CIC_COMMON, "benign": "normal", "portscan": "Probe",
            "bot": "CIC17:Botnet", "infiltration": "CIC17:Infiltration",
            "heartbleed": "CIC17:Heartbleed", "ftp-patator": "CIC17:FTP authentication attack",
            "ssh-patator": "CIC17:SSH authentication attack"}
CIC_2018 = {**CIC_COMMON, **dict.fromkeys(("dos attacks-goldeneye", "dos attacks-hulk",
                                         "dos attacks-slowhttptest", "dos attacks-slowloris"), "DoS"),
            "benign": "normal", "bot": "CIC18:Botnet",
            "infilteration": "CIC18:Infiltration", "infiltration": "CIC18:Infiltration",
            "ftp-bruteforce": "CIC18:FTP authentication attack", "ssh-bruteforce": "CIC18:SSH authentication attack"}
CIC_DDOS = {**dict.fromkeys(("drdos_dns","drdos_ldap","drdos_mssql","drdos_netbios","drdos_ntp",
                           "drdos_snmp","drdos_ssdp","drdos_udp","ldap","mssql","netbios","portmap",
                           "syn","tftp","udp","udp-lag","udplag","webddos"), "DoS"),
            "benign": "normal", "portscan": "Probe"}
UNSW = {"normal": "normal", "dos": "DoS", "reconnaissance": "Probe", **{
    label.lower(): "UNSW:" + label for label in
    ("Fuzzers","Analysis","Backdoors","Exploits","Generic","Shellcode","Worms")
}}
TON = {"normal": "normal", "dos": "DoS", "ddos": "DoS", "scanning": "Probe", **{
    label: "TON:" + label for label in
    ("backdoor","injection","mitm","password","ransomware","xss")
}}
ADAPTERS = {
    "cic-ids2017": ("label", CIC_2017, ("flow duration","total fwd packets","total backward packets")),
    "cse-cic-ids2018": ("label", CIC_2018, ("flow duration","tot fwd pkts","tot bwd pkts")),
    "cic-ddos2019": ("label", CIC_DDOS, ("flow duration","total fwd packets","total backward packets")),
    "unsw-nb15": ("attack_cat", UNSW, ("dur","spkts","dpkts")),
    "ton-iot-network": ("type", TON, ("duration","src_pkts","dst_pkts")),
}


def file_hash(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def inventory():
    historical = load("KDDTrain+.txt")
    return {
        "nsl-kdd": {"track": "historical_only", "features": len(FEATURE_ORDER),
                    "sha256": EXPECTED, "training_class_counts": historical["label"].value_counts().to_dict(),
                    "known_families": sorted(set(LABEL_MAP.values()))},
        **{name: {"track": "requires_local_verified_manifest", "known_families": sorted(set(labels.values()))}
           for name, (_, labels, _) in ADAPTERS.items()},
    }


def table_from_manifest(path):
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("purpose") != "development":
        raise ValueError("Only development-purpose input may be opened.")
    name = manifest["dataset"]
    label_column, labels, known_columns = ADAPTERS[name]
    bindings = dict(zip(SHARED, known_columns))
    for key in ("version","terms_reference","source_url","capture_definition","equivalence_evidence"):
        if not isinstance(manifest.get(key), str) or not manifest[key].strip():
            raise ValueError(f"{name} needs documented {key}.")
    data_path = path.parent / manifest["table"]
    if data_path.suffix.lower() != ".csv" or file_hash(data_path) != manifest["sha256"]:
        raise ValueError(f"Versioned CSV integrity check failed for {name}.")
    raw = pd.read_csv(data_path, keep_default_na=False)
    raw.columns = raw.columns.str.strip().str.lower()
    if raw.columns.duplicated().any():
        raise ValueError(f"Duplicate normalized headers for {name}.")
    group_column = manifest["group_column"].strip().lower()
    features = manifest["features"]
    if set(features) != set(SHARED):
        raise ValueError(f"{name} lacks verified shared features.")
    if str(group_column) == label_column:
        raise ValueError("Use capture or session groups independent of labels.")
    normalized = pd.DataFrame({"dataset": name, "original_label": raw[label_column].astype(str),
                               "group": raw[group_column].astype(str).str.strip()})
    if normalized["group"].eq("").any() or normalized["original_label"].str.strip().eq("").any():
        raise ValueError(f"{name} contains missing group or label values.")
    normalized["label"] = normalized["original_label"].str.strip().str.lower().map(labels).fillna("Unknown")
    for canonical, specification in features.items():
        column = specification["column"].strip().lower()
        expected_unit = "seconds" if canonical == "duration_seconds" else "packets"
        input_unit = specification["unit"]
        if column != bindings[canonical] or column == group_column:
            raise ValueError(f"Unexpected feature binding {canonical} for {name}.")
        if input_unit != expected_unit and (canonical != "duration_seconds" or input_unit != "microseconds"):
            raise ValueError(f"Unsupported units for {canonical}.")
        values = pd.to_numeric(raw[column], errors="raise")
        if not np.isfinite(values).all() or (values < 0).any() or (
            expected_unit == "packets" and (values % 1 != 0).any()
        ):
            raise ValueError(f"Invalid values for {canonical} in {name}.")
        normalized[canonical] = values / 1_000_000 if input_unit == "microseconds" else values
    details = {key: manifest[key] for key in ("version","terms_reference","source_url","capture_definition",
                                             "equivalence_evidence","sha256")}
    details["rows"] = len(normalized)
    details["original_label_counts"] = normalized["original_label"].value_counts().to_dict()
    details["mapped_label_counts"] = normalized["label"].value_counts().to_dict()
    details["group_count"] = normalized["group"].nunique()
    return normalized, details


def clean_pool(tables):
    pool = pd.concat(tables, ignore_index=True)
    # Shared-vector duplicates must not bridge groups, datasets, or label decisions.
    pool["capture_scope"] = pool["dataset"] + ":" + pool["group"]
    duplicates = pool.groupby(list(SHARED), dropna=False)[["capture_scope","label"]].transform("nunique")
    clean = pool[duplicates.le(1).all(axis=1)].drop_duplicates(list(SHARED))
    return clean.loc[clean["label"].isin(FAMILIES)].copy()


def results(train, check):
    if len(set(train["label"])) < 2 or set(train["label"]) != set(check["label"]) or "normal" not in set(check["label"]):
        return {"status": "insufficient compatible label support"}
    with threadpool_limits(limits=2):
        model = HistGradientBoostingClassifier(max_iter=100, random_state=42).fit(train[list(SHARED)], train["label"])
        predicted = model.predict(check[list(SHARED)])
    matrix = confusion_matrix(check["label"], predicted, labels=FAMILIES)
    return {"training_counts": train["label"].value_counts().to_dict(),
            "evaluation_counts": check["label"].value_counts().to_dict(), "labels": FAMILIES,
            "confusion_matrix": matrix.tolist(),
            "false_alerts_per_10000_normal": float(matrix[0, 1:].sum() * 10000 / matrix[0].sum()),
            "macro_f1": f1_score(check["label"], predicted, labels=sorted(set(check["label"])), average="macro"),
            "per_class": classification_report(check["label"], predicted, labels=FAMILIES, output_dict=True, zero_division=0)}


def grouped_comparison(tables):
    clean = clean_pool(tables)
    partitions = {}
    for source, data in clean.groupby("dataset"):
        if data["group"].nunique() < 2:
            continue
        training, check = next(GroupShuffleSplit(n_splits=1, test_size=.2, random_state=42).split(data, groups=data["group"]))
        partitions[source] = (data.iloc[training], data.iloc[check])
    if len(partitions) < 2:
        return {"status": "requires at least two compatible datasets with non-overlapping groups",
                "eligible_rows_after_filter": clean["dataset"].value_counts().to_dict()}
    pooled = pd.concat([train for train, _ in partitions.values()])
    held = pd.concat([check for _, check in partitions.values()])
    with threadpool_limits(limits=2):
        source_model = HistGradientBoostingClassifier(max_iter=40, random_state=42)
        source_model.fit(pooled[list(SHARED)], pooled["dataset"])
        source_accuracy = float(source_model.score(held[list(SHARED)], held["dataset"]))
    return {
        "eligible_rows_after_filter": clean["dataset"].value_counts().to_dict(),
        "source_identity_probe": {"held_group_accuracy": source_accuracy,
                                  "majority_accuracy": float(held["dataset"].value_counts(normalize=True).max())},
        "by_source": {
            source: {"within_source": results(train, check), "pooled": results(pooled, check),
                     "unseen_source": results(pooled[pooled["dataset"].ne(source)], check),
                     "fit_group_hashes": sorted(hashlib.sha256(value.encode()).hexdigest() for value in set(train["group"])),
                     "evaluation_group_hashes": sorted(hashlib.sha256(value.encode()).hexdigest() for value in set(check["group"]))}
            for source, (train, check) in partitions.items()
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error("Choose a new output path.")
    data = inventory()
    tables, seen = [], set()
    for manifest in arguments.manifest:
        table, details = table_from_manifest(manifest)
        if table.empty:
            parser.error("Empty source table.")
        name = table["dataset"].iat[0]
        if name in seen:
            parser.error("Supply one combined manifest and table per dataset.")
        seen.add(name)
        data[name]["verified_intake"] = details
        tables.append(table)
    report = {"inventory": data, "pooled_comparison": grouped_comparison(tables) if tables else {
        "status": "No verified normalized source manifests supplied."
    }}
    with arguments.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")