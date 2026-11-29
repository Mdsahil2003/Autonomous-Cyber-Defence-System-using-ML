"""Trace exact CIC archive export conflicts with versioned, hash-bound row references."""
import argparse
from collections import Counter, defaultdict
from hashlib import blake2b, sha256
import json
from pathlib import Path

from soc_archive_audit import SPLITS
from soc_modern_sample import COLUMNS


def rows(path, verified_sha256):
    with path.open("rb", buffering=8 * 1024 * 1024) as stream:
        header = stream.readline()
        digest = sha256(header)
        header = header.rstrip(b"\r\n")
        columns = header.decode("utf-8-sig").split(",")
        if columns[-1] != "Label" or len(columns) != len(set(columns)):
            raise ValueError(f"Unexpected CSV schema in {path.name}")
        schema = blake2b(header, digest_size=8).digest()
        for line_number, raw in enumerate(stream, start=2):
            digest.update(raw)
            line = raw.rstrip(b"\r\n")
            body, _, label = line.rpartition(b",")
            if label == b"Label" or line.count(b",") != len(columns) - 1:
                continue
            yield columns, line_number, line, label, blake2b(schema + body, digest_size=16).digest()
    if digest.hexdigest() != verified_sha256:
        raise ValueError(f"Source SHA-256 mismatch: {path.name}")


def conflicts(path, verified_sha256):
    first_labels, conflicting = {}, set()
    for _, _, _, label, body in rows(path, verified_sha256):
        if first_labels.setdefault(body, label) != label:
            conflicting.add(body)
    del first_labels
    groups = {}
    for columns, line_number, line, label, body in rows(path, verified_sha256):
        if body not in conflicting:
            continue
        group = groups.get(body)
        if group is None:
            values = line.decode("utf-8").split(",")
            fields = dict(zip(columns, values))
            group = groups[body] = {
                "fingerprint": body.hex(),
                "classification": "unresolved_label_conflict",
                "source_timestamp": fields["Timestamp"],
                "source_protocol": int(fields["Protocol"]),
                "measurements": {name: int(fields[name]) for name in COLUMNS[:3]},
                "records": [],
            }
        group["records"].append({
            "line": line_number, "label": label.decode("utf-8"),
            "row_fingerprint": blake2b(line, digest_size=16).hexdigest(),
        })
    return columns, sorted(groups.values(), key=lambda item: item["fingerprint"])


def audit(archive, inventory, duplicate_audit):
    result = {}
    for name, count in duplicate_audit["archive"]["by_file"].items():
        if not count["conflicting_observation_groups"]:
            continue
        known = inventory["files"][name]
        columns, groups = conflicts(archive / name, known["sha256"])
        roles = SPLITS[known["capture_day"]]
        stable = sorted({"Flow ID", "Src IP", "Dst IP", "Src Port"}.intersection(columns))
        if stable:
            raise ValueError(f"Unexpected identity columns require investigation in {name}")
        labels = Counter(row["label"] for group in groups for row in group["records"])
        family = {"Benign": "normal", "Infilteration": "infiltration"}
        if set(labels) != set(family):
            raise ValueError(f"Unknown conflict label in {name}")
        group_count = count["conflicting_observation_groups"]
        record_count = count["records_in_conflicting_observations"]
        if len(groups) != group_count or sum(labels.values()) != record_count:
            raise ValueError(f"Conflict counts differ from the prior duplicate audit: {name}")
        result[name] = {
            "sha256": known["sha256"], "capture_day": known["capture_day"], "split": roles,
            "available_identity_columns": ["Timestamp", "Protocol", "Dst Port"],
            "stable_identity_columns": stable,
            "classes": {"confirmed_duplicate_export": 0, "genuine_repeat_observation": 0,
                        "unresolved_label_conflict": len(groups)},
            "raw_label_counts": labels,
            "family_counts": {family[label]: total for label, total in labels.items()},
            "label_corrections": 0,
            "groups": groups,
        }
    return {
        "manifest_version": 1,
        "purpose": "Historical archive ambiguity research; no production evidence",
        "classification_basis": "No stable flow key or verified one-to-one link to a corrected reference",
        "source_timestamp_definition": "Source-local seconds, timezone unspecified",
        "observation_fingerprint": "BLAKE2b-128 of BLAKE2b-64(header without line endings) + original row body without label",
        "record_reference": "1-based physical CSV line and BLAKE2b-128 of the original row without line endings",
        "captures": result,
    }


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--duplicate-audit", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new manifest path.")
    result = audit(args.archive, read(args.inventory), read(args.duplicate_audit))
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, separators=(",", ":"), allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
