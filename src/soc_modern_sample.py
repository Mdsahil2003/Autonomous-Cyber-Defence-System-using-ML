"""Extract reproducible, sanitized development samples from public CIC-IDS2018 flow tables."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime
from hashlib import sha256
import io
import json
from pathlib import Path
from urllib.request import Request, urlopen

BASE = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
OBJECTS = {
    "2018-02-15": "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
    "2018-02-16": "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
    "2018-02-21": "Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv",
}
COLUMNS = ("Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "Label", "Timestamp")
CHUNK = 256 * 1024
RANGES = 12


def request_range(url, start, stop, expected_size, etag):
    headers = {"Range": f"bytes={start}-{stop}", "If-Match": etag}
    with urlopen(Request(url, headers=headers), timeout=45) as result:
        if (result.status != 206 or result.headers["ETag"] != etag
            or result.headers["Content-Range"] != f"bytes {start}-{stop}/{expected_size}"):
            raise ValueError("Public object version or byte range differed from the requested sample.")
        content = result.read(stop - start + 2)
    if len(content) != stop - start + 1:
        raise ValueError("Incomplete public byte range.")
    return content


def capture(day, name, writer, *, include_protocol=False, pinned=None):
    url = BASE + name
    with urlopen(Request(url, method="HEAD"), timeout=30) as response:
        length = int(response.headers["Content-Length"])
        etag = response.headers["ETag"]
        modified = response.headers["Last-Modified"]
    header_block = request_range(url, 0, 4095, length, etag)
    headers = next(csv.reader([header_block.decode("utf-8-sig").splitlines()[0]]))
    columns = [headers.index(name) for name in COLUMNS]
    protocol_column = headers.index("Protocol") if include_protocol else None
    starts = [i * (length - CHUNK) // (RANGES - 1) for i in range(RANGES)]
    if starts[1] < CHUNK:
        raise ValueError("Sample ranges must be disjoint.")
    ranges, counts, rejected = [], Counter(), Counter()
    min_time, max_time = None, None
    def fetch(start):
        return request_range(url, start, start + CHUNK - 1, length, etag)
    with ThreadPoolExecutor(max_workers=6) as executor:
        for start, content in zip(starts, executor.map(fetch, starts)):
            ranges.append({"start": start, "bytes": len(content), "sha256": sha256(content).hexdigest()})
            if pinned is not None and (etag != pinned["etag"] or length != pinned["source_bytes"]
                                       or ranges[-1] != pinned["raw_ranges"][len(ranges) - 1]):
                raise ValueError("Sample differs from the version recorded in the original manifest.")
            # Ignore both boundary lines and the header rather than accepting partial records.
            lines = content.decode("utf-8", errors="strict").split("\n")[1:-1]
            for row in csv.reader(lines):
                if len(row) != len(headers):
                    rejected["row_shape"] += 1
                    continue
                duration, fwd, bwd, label, timestamp = (row[index].strip() for index in columns)
                try:
                    numbers = tuple(map(int, (duration, fwd, bwd)))
                    stamp = datetime.strptime(timestamp, "%d/%m/%Y %H:%M:%S")
                    if min(numbers) < 0 or stamp.date().isoformat() != day or not label:
                        raise ValueError
                except ValueError:
                    rejected["invalid_feature_time_or_label"] += 1
                    continue
                record = (*numbers, label, stamp.isoformat(), day)
                if protocol_column is not None:
                    record += (row[protocol_column].strip(),)
                writer.writerow(record)
                counts[label] += 1
                min_time = min(min_time or stamp, stamp)
                max_time = max(max_time or stamp, stamp)
    if not counts:
        raise ValueError(f"No valid observations for {day}.")
    return {"url": url, "source_bytes": length, "etag": etag, "last_modified": modified,
            "capture_day": day, "labels": dict(counts), "rejected": dict(rejected),
            "observed_time_start_source_local": min_time.isoformat(), "observed_time_end_source_local": max_time.isoformat(),
            "raw_ranges": ranges}


def run(output):
    output.mkdir(exist_ok=False)
    sanitized = output / "cic2018-sanitary-sample.csv"
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow((*COLUMNS, "capture"))
    sources = [capture(day, name, writer) for day, name in OBJECTS.items()]
    content = buffer.getvalue().encode("utf-8")
    sanitized.write_bytes(content)
    manifest = {
        "purpose": "development", "dataset": "cse-cic-ids2018", "table": sanitized.name,
        "sha256": sha256(content).hexdigest(), "source_url": "https://registry.opendata.aws/cse-cic-ids2018/",
        "version": "Official public S3 objects pinned by ETag and per-range SHA-256; sampled bytes only",
        "terms_reference": "https://www.unb.ca/cic/datasets/ids-2018.html",
        "citation": "CSE-CIC-IDS2018 from Registry of Open Data on AWS and Sharafaldin et al., Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.",
        "capture_definition": "Publisher day in source filename and observation date; timezone unspecified",
        "equivalence_evidence": "CICFlowMeter-V3 closed-flow duration in microseconds and observed forward/reverse packets; no cross-extractor equivalence asserted.",
        "group_column": "capture",
        "features": {
            "duration_seconds": {"column": COLUMNS[0], "unit": "microseconds"},
            "forward_packets": {"column": COLUMNS[1], "unit": "packets"},
            "reverse_packets": {"column": COLUMNS[2], "unit": "packets"},
        },
        "sources": sources, "range_count_per_day": RANGES, "range_size_bytes": CHUNK,
        "temporal_status": "Capture days available; no flow entity ID in selected feature table, irregular event spacing.",
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({source["capture_day"]: source["labels"] for source in sources}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    run(parser.parse_args().output_dir)