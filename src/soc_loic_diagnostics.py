"""Trace CIC-IDS2018 LOIC-UDP scores and check a separate benign capture."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path

import numpy as np
import pandas as pd

from soc_flow_range import MESSAGE, advisory_overlap, outside_training, range_summary, training_bounds
from soc_modern_compare import BUDGET, chronological_partitions, compare
from soc_modern_sample import BASE, COLUMNS, capture
from soc_multi_dataset import SHARED, clean_pool, table_from_manifest

LOIC = "DDOS attack-LOIC-UDP"
COLUMNS_WITH_PROTOCOL = (*COLUMNS, "capture", "Protocol")
BENIGN_DAY = "2018-02-22"
BENIGN_OBJECT = "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv"


def read_sample(sources):
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS_WITH_PROTOCOL)
    provenance = [
        capture(day, name, writer, include_protocol=True, pinned=pinned)
        for day, name, pinned in sources
    ]
    return pd.read_csv(io.StringIO(buffer.getvalue()), keep_default_na=False), provenance


def key_columns():
    return ["group", "original_label", *SHARED]


def protocol_index(frame):
    def distinct(values):
        return ",".join(sorted({str(value) for value in values}))

    return frame.groupby(key_columns())["Protocol"].agg(distinct)


def protocol_names(index, frame):
    keys = pd.MultiIndex.from_frame(frame[key_columns()])
    return index.reindex(keys).to_numpy()


def support(frame):
    return frame.groupby("group")["original_label"].value_counts().unstack(fill_value=0).to_dict("index")


def interval(values):
    return [float(value) for value in np.quantile(values, [0, .5, 1])]


def rate(alerts, rows):
    return {"rows": rows, "alerts": alerts, "alerts_per_10000": 10000 * alerts / rows if rows else None}


def run(manifest, evidence_output=None):
    raw, _ = table_from_manifest(manifest)
    source = json.loads(manifest.read_text(encoding="utf-8"))
    sources = [(item["capture_day"], item["url"].removeprefix(BASE), item) for item in source["sources"]]
    replay, pinned = read_sample(sources)
    projection = replay[list(COLUMNS_WITH_PROTOCOL[:-1])].to_csv(index=False, lineterminator="\n")
    if sha256(projection.encode("utf-8")).hexdigest() != source["sha256"]:
        raise ValueError("Recovered sample does not reproduce the original CSV hash.")
    raw["Protocol"] = replay["Protocol"].to_numpy()
    protocols = protocol_index(raw)

    separate, separate_sources = read_sample([(BENIGN_DAY, BENIGN_OBJECT, None)])
    external = pd.DataFrame({
        "dataset": source["dataset"], "group": separate["capture"], "original_label": separate["Label"],
        "label": separate["Label"].map({"Benign": "normal"}).fillna("Unknown"),
        "duration_seconds": separate["Flow Duration"] / 1_000_000,
        "forward_packets": separate["Tot Fwd Pkts"], "reverse_packets": separate["Tot Bwd Pkts"],
        "Protocol": separate["Protocol"],
    })
    overlaps = pd.MultiIndex.from_frame(external[list(SHARED)]).isin(pd.MultiIndex.from_frame(raw[list(SHARED)]))
    independent = clean_pool([external.loc[~overlaps]])
    external_protocols = protocol_names(protocol_index(external), independent)
    partitions, _ = chronological_partitions(raw)
    bounds = training_bounds(partitions["fit"])
    check = partitions["check"]
    check_outside = outside_training(check, bounds)
    external_outside = outside_training(independent, bounds)
    check_warning = check_outside.any(axis=1).to_numpy()
    external_warning = external_outside.any(axis=1).to_numpy()
    diagnostics = {}

    def observe(name, parts, predict, thresholds):
        check = parts["check"]
        check_protocols = protocol_names(protocols, check)
        if pd.isna(check_protocols).any() or pd.isna(external_protocols).any():
            raise ValueError("Missing source protocol attribution.")
        loic = check["original_label"].eq(LOIC).to_numpy()
        normal = check["label"].eq("normal").to_numpy()
        if not loic.any() or not (normal & (check_protocols == "17")).any() or not (external_protocols == "17").any():
            raise ValueError("The samples require diagnostic LOIC-UDP and benign source-coded UDP support.")
        raw_scores, scores = predict(check)
        _, external_scores = predict(independent)
        detailed = {}
        for point, threshold in thresholds.items():
            alert = scores >= threshold
            outside = external_scores >= threshold
            detailed[point] = {
                "threshold": float(threshold) if np.isfinite(threshold) else None,
                "loic_dos_predictions": int((loic & alert).sum()),
                "loic_normal_predictions": int((loic & ~alert).sum()),
                "check_normal": rate(int((normal & alert).sum()), int(normal.sum())),
                "check_source_udp_normal": rate(int((normal & (check_protocols == "17") & alert).sum()),
                                                 int((normal & (check_protocols == "17")).sum())),
                "range_advisory_overlap": {
                    "check": advisory_overlap(check_warning, alert),
                    "check_normal": advisory_overlap(check_warning[normal], alert[normal]),
                    "separate_normal": advisory_overlap(external_warning, outside),
                },
                "check_overall_budget_pass": bool(alert[normal].mean() <= BUDGET),
                "separate_normal": rate(int(outside.sum()), len(independent)),
                "separate_source_udp_normal": rate(int((outside & (external_protocols == "17")).sum()),
                                                    int((external_protocols == "17").sum())),
            }
        diagnostics[name] = {
            "loic_raw_probability_min_median_max": interval(raw_scores[loic]),
            "loic_calibrated_probability_min_median_max": interval(scores[loic]),
            "loic_log_odds_guard_rows": int(((raw_scores[loic] < 1e-9) | (raw_scores[loic] > 1 - 1e-9)).sum()),
            "check_benign_protocol_codes": dict(Counter(check_protocols[normal])),
            "operating_points": detailed,
        }
        capture_rows = raw[raw["original_label"].eq(LOIC)]
        if len(capture_rows) != loic.sum():
            raise ValueError("Some original LOIC rows did not reach scoring.")
        return None

    comparison = compare(manifest, observe)
    loic_rows = raw[raw["original_label"].eq(LOIC)]
    udp = check["label"].eq("normal").to_numpy() & (protocol_names(protocols, check) == "17")
    external_udp = external_protocols == "17"
    if evidence_output is not None:
        with evidence_output.open("x", encoding="utf-8") as stream:
            for frame, outside in ((check, check_outside), (independent, external_outside)):
                flagged = outside.loc[outside.any(axis=1)]
                fields = frame.loc[flagged.index, ["group", *SHARED]]
                for entry, reasons in zip(fields.to_dict("records"), flagged.to_dict("records")):
                    stream.write(json.dumps({
                        "message": MESSAGE,
                        "capture": entry.pop("group"),
                        "measurements": entry,
                        "outside_training_range": [feature for feature, flagged in reasons.items() if flagged],
                    }, allow_nan=False) + "\n")
    return {
        "scope": "Retrospective diagnostics and separately captured benign stress; development only",
        "sample_projection_sha256": source["sha256"],
        "pinned_sources_verified": [item["capture_day"] for item in pinned],
        "native_counts_before_exclusions": support(raw),
        "loic_source_protocol_codes": {str(key): int(value) for key, value in loic_rows["Protocol"].value_counts().items()},
        "loic_validated_feature_min_median_max": {key: interval(loic_rows[key]) for key in SHARED},
        "full_comparison": comparison,
        "score_trace": diagnostics,
        "range_advisory": {
            "message": MESSAGE,
            "fit_capture": partitions["fit"]["group"].iloc[0],
            "fit_observations": len(partitions["fit"]),
            "training_bounds": bounds.to_dict(),
            "check_by_native_label": {
                label: range_summary(frame, bounds, check_outside.loc[frame.index])
                for label, frame in check.groupby("original_label")
            },
            "check_benign_udp": range_summary(check.loc[udp], bounds, check_outside.loc[udp]),
            "separate_benign": range_summary(independent, bounds, external_outside),
            "separate_benign_udp": range_summary(independent.loc[external_udp], bounds,
                                                external_outside.loc[external_udp]),
        },
        "separate_source": separate_sources[0],
        "separate_excluded_exact_matches": int(overlaps.sum()),
        "separate_benign_protocol_codes": dict(Counter(external_protocols)),
        "precision_scope": "Binary DoS classifier; LOIC subtype precision is undefined",
        "protocol_scope": "Publisher-coded flow protocol; mixed codes for a vector are excluded from UDP denominators",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence-output", type=Path, help="New local JSONL path for per-observation advisory evidence.")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path.")
    if args.evidence_output is not None and (args.evidence_output.exists()
                                            or args.evidence_output.resolve() == args.output.resolve()):
        parser.error("Choose a separate new local evidence path.")
    results = run(args.manifest, args.evidence_output)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(results, stream, indent=2, allow_nan=False)
        stream.write("\n")
