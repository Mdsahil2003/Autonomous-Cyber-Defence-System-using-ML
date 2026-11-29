"""Audit duplicate exports and distinct observation label conflicts without changing inputs."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

import numpy as np

RECORD = np.dtype([("body", "V16"), ("label", "u1"), ("file", "u1")])
SKIP_DIRS = {".git", ".venv", ".soc-venv", ".training-venv", "venv", "__pycache__", ".secrets"}


def batches(rows, size=250_000):
    start = 0
    while start < len(rows):
        stop = min(start + size, len(rows))
        while stop < len(rows) and rows["body"][stop - 1] == rows["body"][stop]:
            stop += 1
        yield rows[start:stop]
        start = stop


def fingerprint_summary(rows):
    counts = Counter()
    for block in batches(rows):
        body, tag, source = (block[name] for name in ("body", "label", "file"))
        same_body = body[1:] == body[:-1]
        same_label = tag[1:] == tag[:-1]
        starts = np.r_[0, np.flatnonzero(~same_body) + 1]
        counts["records"] += len(block)
        counts["duplicate_record_excess"] += int((same_body & same_label).sum())
        counts["duplicate_record_groups"] += int(np.count_nonzero(
            (same_body & same_label) & ~np.r_[False, (same_body & same_label)[:-1]]
        )) if len(block) > 1 else 0
        conflicts = np.logical_or.reduceat(np.r_[False, same_body & ~same_label], starts)
        counts["conflicting_observation_groups"] += int(conflicts.sum())
        counts["records_in_conflicting_observations"] += int(np.diff(np.r_[starts, len(block)])[conflicts].sum())
        many_files = np.minimum.reduceat(source, starts) != np.maximum.reduceat(source, starts)
        counts["observations_in_multiple_files"] += int(many_files.sum())
    return dict(counts)


def archive_records(path, expected, file_number, label_ids, destination):
    digest = hashlib.sha256()
    with path.open("rb", buffering=16 * 1024 * 1024) as stream:
        header = stream.readline()
        digest.update(header)
        if header.rstrip(b"\r\n").rsplit(b",", 1)[-1] != b"Label":
            raise ValueError(f"Unexpected archive label column: {path.name}")
        width = header.count(b",")
        schema = hashlib.blake2b(header.rstrip(b"\r\n"), digest_size=8).digest()
        count = 0
        buffer = bytearray()
        for raw in stream:
            digest.update(raw)
            line = raw.rstrip(b"\r\n")
            body, _, label = line.rpartition(b",")
            if label == b"Label" or line.count(b",") != width:
                continue
            if label not in label_ids:
                label_ids[label] = len(label_ids)
                if len(label_ids) > 256:
                    raise ValueError("Archive exceeds the audit label dictionary capacity.")
            buffer.extend(hashlib.blake2b(schema + body, digest_size=16).digest())
            buffer.extend((label_ids[label], file_number))
            if len(buffer) >= RECORD.itemsize * 100_000:
                count = flush(destination, buffer, count)
        count = flush(destination, buffer, count)
    if digest.hexdigest() != expected["sha256"]:
        raise ValueError(f"Archive SHA-256 differs from the verified inventory: {path.name}")
    return digest.hexdigest(), count


def flush(destination, buffer, count):
    rows = np.frombuffer(buffer, dtype=RECORD)
    destination[count:count + len(rows)] = rows
    length = len(rows)
    del rows
    buffer.clear()
    return count + length


def historical(root):
    paths = ("KDDTrain+.txt", "KDDTest+.txt", "KDDTest-21.txt", "KDDTrain+_20Percent.txt")
    data, aliases = {}, {}
    for name in paths:
        primary = root / "data" / name
        alias = root / "data" / "nsl-kdd" / name
        aliases[name] = sha256(primary) == sha256(alias)
        with primary.open(encoding="ascii", newline="") as stream:
            features = defaultdict(Counter)
            for line in stream:
                *values, label, _difficulty = line.strip().split(",")
                if len(values) != 41:
                    raise ValueError(f"Unexpected historical feature count in {name}")
                features[tuple(values)][label] += 1
        data[name] = features
    metrics = {}
    for name, records in data.items():
        metrics[name] = {
            "rows": sum(sum(row.values()) for row in records.values()),
            "feature_vectors": len(records),
            "same_label_excess": sum(sum(row.values()) - len(row) for row in records.values()),
            "conflicting_label_vectors": sum(len(row) > 1 for row in records.values()),
        }
    overlap = {}
    for first, second in ((paths[0], paths[1]), (paths[1], paths[2]), (paths[0], paths[3])):
        common = data[first].keys() & data[second].keys()
        overlap[f"{first} / {second}"] = {
            "shared_feature_vectors": len(common),
            "shared_with_common_label": sum(bool(data[first][key].keys() & data[second][key].keys()) for key in common),
            "shared_with_differing_label_sets": sum(data[first][key].keys() != data[second][key].keys() for key in common),
        }
    return {"files": metrics, "overlap": overlap, "byte_identical_bundled_aliases": aliases}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def project_hashes(root, archive_hashes, excluded=()):
    from os import walk

    def private(path):
        name = path.name.casefold()
        return (path.resolve() in excluded or path.is_symlink() or path.is_junction()
                or name in {".env", "credentials"} or "sealed" in name or "holdout" in name)

    by_hash = defaultdict(list)
    files, total_bytes = 0, 0
    for folder, dirs, names in walk(root):
        dirs[:] = sorted(name for name in set(dirs) - SKIP_DIRS if not private(Path(folder) / name))
        for name in sorted(names):
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if private(path):
                continue
            digest = archive_hashes.get(relative) or sha256(path)
            by_hash[digest].append(relative)
            files += 1
            total_bytes += path.stat().st_size
    return {
        "files_hashed": files, "bytes_hashed": total_bytes,
        "duplicate_file_groups": {key: paths for key, paths in by_hash.items() if len(paths) > 1},
        "excluded_directory_names": sorted(SKIP_DIRS),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--exclude", type=Path, action="append", default=[],
                        help="Private input or directory to exclude from the workspace scan.")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output path.")
    root = Path.cwd()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))["files"]
    if len(list((root / "archive").glob("*.csv"))) != len(inventory):
        parser.error("Archive differs from the prior inventory.")
    summaries, hashes, labels = {}, {}, {}
    capacity = sum(item["rows_excluding_header"] for item in inventory.values())
    block = np.empty(capacity, dtype=RECORD)
    offset = 0
    for number, (name, item) in enumerate(inventory.items()):
        digest, length = archive_records(root / "archive" / name, item, number, labels, block[offset:])
        current = block[offset:offset + length]
        current.sort(order=("body", "label", "file"))
        summaries[name] = fingerprint_summary(current)
        if summaries[name]["duplicate_record_excess"] != item["exact_duplicate_rows"]:
            raise ValueError(f"Repeated row count differs from the previous audit: {name}")
        del current
        offset += length
        hashes[f"archive/{name}"] = digest
        print(name, summaries[name], flush=True)
    block[:offset].sort(order=("body", "label", "file"))
    archive = fingerprint_summary(block[:offset])
    del block
    result = {
        "archive": {"combined": archive, "by_file": summaries, "archive_sha256": hashes,
                    "identity": "Schema-tagged all exported fields except the native label; exact textual values"},
        "nsl_kdd": historical(root),
        "workspace": project_hashes(root, hashes, {path.resolve() for path in [*args.exclude, args.output]}),
    }
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
