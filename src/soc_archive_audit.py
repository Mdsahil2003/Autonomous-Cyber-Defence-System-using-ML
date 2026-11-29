"""Stream local CIC-IDS2018 archives and extract a bounded, labeled development sample."""
import argparse
from collections import Counter
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

import numpy as np

from soc_modern_sample import COLUMNS
from soc_multi_dataset import ADAPTERS, file_hash

EXTENSIONS = {".csv", ".xls", ".xlsx", ".xlsm", ".xlsb"}
# Dates used previously stay in development. Feb 20 has documented label ambiguity.
SPLITS = {
    "2018-02-14": "fit", "2018-02-15": "fit", "2018-02-21": "fit",
    "2018-02-16": "tune", "2018-02-22": "tune", "2018-02-23": "tune",
    "2018-02-28": "check", "2018-03-01": "check", "2018-03-02": "check",
    "2018-02-20": "quarantined",
}
MISSING = {b"", b"nan", b"na", b"n/a", b"null", b"none"}
NONFINITE = {b"infinity", b"+infinity", b"-infinity", b"inf", b"+inf", b"-inf"}
TIMESTAMP = re.compile(rb"(\d{2})/(\d{2})/(\d{4}) (\d{2}:\d{2}:\d{2})")
SCHEMA = ADAPTERS["cse-cic-ids2018"]
SAMPLED_LABELS = {"benign", "ddos attack-hoic", "dos attacks-hulk", "bot", "ftp-bruteforce", "ssh-bruteforce"}


def prior_records(manifest):
    source = json.loads(manifest.read_text(encoding="utf-8"))
    table = manifest.parent / source["table"]
    if source["purpose"] != "development" or file_hash(table) != source["sha256"]:
        raise ValueError("Prior sample integrity check failed.")
    rows = {}
    with table.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            stamp = datetime.fromisoformat(row["Timestamp"]).strftime("%d/%m/%Y %H:%M:%S").encode()
            key = (stamp, *(int(row[name]) for name in COLUMNS[:3]), row["Label"].strip().casefold())
            counts = rows.setdefault(row["capture"], Counter())
            counts[key] += 1
    return rows, source


def audit(path, day, prior, writer):
    labels, protocols, udp_labels, missing, nonfinite = (Counter() for _ in range(5))
    rejected, dates, overlap, sampled = (Counter() for _ in range(4))
    raw_hashes = bytearray()
    digest = hashlib.sha256()
    records, first, last = 0, None, None
    february_twenty = day == "2018-02-20"
    role = SPLITS.get(day, "quarantined")
    day_bytes = datetime.fromisoformat(day).strftime("%d/%m/%Y").encode()
    seen_prior = Counter()
    with path.open("rb", buffering=8 * 1024 * 1024) as stream:
        header = stream.readline()
        digest.update(header)
        columns = next(csv.reader([header.decode("utf-8-sig").rstrip("\r\n")]))
        lower = [name.strip().lower() for name in columns]
        if len(lower) != len(set(lower)):
            raise ValueError(f"Ambiguous columns: {path.name}")
        i_duration, i_fwd, i_bwd = (lower.index(name) for name in SCHEMA[2])
        i_time, i_protocol, i_label = (lower.index(name) for name in ("timestamp", "protocol", SCHEMA[0]))
        for raw in stream:
            records += 1
            digest.update(raw)
            line = raw.rstrip(b"\r\n")
            if b'"' in line:
                try:
                    cells = [cell.encode() for cell in next(csv.reader([line.decode("utf-8")], strict=True))]
                except (csv.Error, UnicodeError, StopIteration):
                    rejected["csv_syntax"] += 1
                    continue
            else:
                cells = line.split(b",")
            if len(cells) != len(columns):
                rejected["column_count"] += 1
                continue
            if cells[i_label] == b"Label" and cells[i_time] == b"Timestamp":
                rejected["repeated_header"] += 1
                continue
            row_hash = hashlib.blake2b(line, digest_size=16).digest()
            raw_hashes.extend(row_hash)
            if (b",," in line or b", " in line or line.startswith(b",") or line.endswith(b",")
                or any(token in line for token in (b"NaN", b"nan", b"Infinity", b"inf", b"NULL", b"null", b",NA", b",N/A", b",None"))):
                for column, cell in zip(columns, cells):
                    scalar = cell.strip().lower()
                    if scalar in MISSING:
                        missing[column] += 1
                    if scalar in NONFINITE:
                        nonfinite[column] += 1
            try:
                label = cells[i_label].decode("utf-8").strip()
            except UnicodeError:
                rejected["label_encoding"] += 1
                continue
            if not label:
                rejected["missing_label"] += 1
                continue
            labels[label] += 1
            protocol = cells[i_protocol].strip()
            protocols[protocol.decode("ascii", errors="replace")] += 1
            if protocol == b"17":
                udp_labels[label] += 1
            stamp = cells[i_time].strip()
            match = TIMESTAMP.fullmatch(stamp)
            if not match:
                rejected["timestamp_format"] += 1
                continue
            dd, mm, yyyy, clock = match.groups()
            date = b"-".join((yyyy, mm, dd))
            dates[date.decode()] += 1
            order = date + b"T" + clock
            first = order if first is None else min(first, order)
            last = order if last is None else max(last, order)
            try:
                values = (int(cells[i_duration]), int(cells[i_fwd]), int(cells[i_bwd]))
                protocol_number = int(protocol)
                if min(values) < 0 or not 0 <= protocol_number <= 255:
                    raise ValueError
            except ValueError:
                rejected["invalid_model_features_or_protocol"] += 1
                continue
            normalized = label.casefold()
            if prior:
                key = (stamp, *values, normalized)
                if key in prior:
                    overlap[label] += 1
                    seen_prior[key] += 1
            if (role == "quarantined" or stamp[:10] != day_bytes or
                (normalized in SAMPLED_LABELS and row_hash[0] >= 16)):
                continue
            writer.writerow((day, *values, protocol_number, label, row_hash.hex()))
            sampled[label] += 1
    hashes = np.frombuffer(raw_hashes, dtype="V16")
    hashes.sort()
    duplicate_rows = int(np.count_nonzero(hashes[1:] == hashes[:-1]))
    overlap_coverage = sum(min(count, seen_prior[key]) for key, count in prior.items())
    return {
        "bytes": path.stat().st_size, "sha256": digest.hexdigest(),
        "columns": columns, "header_sha256": hashlib.sha256(header.rstrip(b"\r\n")).hexdigest(),
        "rows_excluding_header": records, "rejected": rejected, "missing_by_column": missing,
        "nonfinite_by_column": nonfinite, "label_counts": labels, "protocol_counts": protocols,
        "source_coded_udp_label_counts": udp_labels, "capture_day": day, "split": role,
        "observed_dates": dates, "first_source_local": first.decode() if first else None,
        "last_source_local": last.decode() if last else None, "exact_duplicate_rows": duplicate_rows,
        "prior_fingerprint_matches_by_label": overlap, "prior_rows_matched": overlap_coverage,
        "prior_rows_expected": sum(prior.values()), "sampled_by_label_before_dedup": sampled,
        "entity_metadata_columns": [name for name in ("Flow ID", "Src IP", "Dst IP", "Src Port") if name in columns],
        "label_quarantine": "Original LOIC-UDP/HTTP label defect" if february_twenty else None,
    }


def verify_spans(path, source):
    with path.open("rb") as stream:
        return [
            span["start"] for span in source["raw_ranges"]
            if stream.seek(span["start"]) == span["start"]
            and hashlib.sha256(stream.read(span["bytes"])).hexdigest() == span["sha256"]
        ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--prior-manifest", type=Path, required=True)
    parser.add_argument("--prior-benign-metrics", type=Path, required=True)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.sample.exists() or args.output.exists():
        parser.error("Choose new output paths.")
    prior, manifest = prior_records(args.prior_manifest)
    benign_source = json.loads(args.prior_benign_metrics.read_text(encoding="utf-8"))["separate_source"]
    sources = {item["capture_day"]: item for item in [*manifest["sources"], benign_source]}
    files = sorted(path for path in args.archive.rglob("*") if path.is_file() and path.suffix.lower() in EXTENSIONS)
    if not files:
        parser.error("No CSV or Excel files found.")
    results = {}
    with args.sample.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("capture", *COLUMNS[:3], "Protocol", "Label", "row_fingerprint"))
        for path in files:
            name = path.relative_to(args.archive).as_posix()
            if path.suffix.lower() != ".csv":
                results[name] = {"sha256": file_hash(path), "status": "Spreadsheet requires an explicit sheet and schema selection"}
                continue
            day = datetime.strptime(path.stem, "%m-%d-%Y").date().isoformat()
            result = audit(path, day, prior.get(day, {}), writer)
            if day in sources:
                source = sources[day]
                spans = verify_spans(path, source)
                result["prior_source_etag"] = source["etag"]
                result["prior_source_size_matches"] = result["bytes"] == source["source_bytes"]
                result["prior_source_ranges_matched"] = len(spans)
                result["prior_source_ranges_expected"] = len(source["raw_ranges"])
            results[name] = result
            print(f"{name}: {result['rows_excluding_header']:,} rows, {len(result['label_counts'])} labels", flush=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump({
            "source": "Local CSE-CIC-IDS2018 archive; prior range verification where available",
            "split_by_capture": SPLITS, "files": results, "sample_sha256": file_hash(args.sample),
            "duplicate_scope": "Byte-equal CSV records after removing line endings, counted by 128-bit BLAKE2b",
            "sample_policy": "Retain one sixteenth by full-row hash for large native classes; retain other eligible rows.",
        }, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
