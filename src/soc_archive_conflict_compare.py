"""Measure the archive cleanup with fixed evaluation rows and separate ambiguity coverage."""
import argparse
import json
from pathlib import Path

import pandas as pd

from soc_archive_compare import BUDGET, compare_models, partitions, scored_metrics
from soc_archive_conflicts import read
from soc_modern_sample import COLUMNS
from soc_multi_dataset import SHARED, file_hash

RENAME = dict(zip(COLUMNS[:4], (*SHARED, "original_label")))


def scored_groups(manifest, parts):
    groups, fingerprints = [], set()
    scope = {}
    for capture in manifest["captures"].values():
        day = capture["capture_day"]
        if capture["split"] != "check" or day not in set(parts["check"]["capture"]):
            raise ValueError("Conflict capture is outside the fixed evaluation scope.")
        scope[day] = capture["family_counts"]
        for group in capture["groups"]:
            if group["classification"] != "unresolved_label_conflict":
                raise ValueError("Unexpected adjudication in this manifest version.")
            groups.append({"capture": day, **group["measurements"]})
            fingerprints.update(row["row_fingerprint"] for row in group["records"])
    frame = pd.DataFrame(groups).rename(columns=RENAME)
    frame["duration_seconds"] /= 1_000_000
    return frame, fingerprints, scope


def stable(metrics):
    if isinstance(metrics, dict):
        return {key: stable(value) for key, value in metrics.items() if key != "cpu_p95_ms"}
    if isinstance(metrics, list):
        return [stable(value) for value in metrics]
    return metrics


def compare(sample, reference, inventory, manifest):
    if file_hash(sample) != reference["sample_sha256"] or manifest["manifest_version"] != 1:
        raise ValueError("Unrecognized conflict manifest or sample fingerprint.")
    for name, capture in manifest["captures"].items():
        source = inventory["files"][name]
        if any(capture[key] != source[key] for key in ("capture_day", "sha256", "split")):
            raise ValueError("Conflict manifest source identity differs from the inventory.")
    raw = pd.read_csv(sample).rename(columns=RENAME)
    raw["duration_seconds"] /= 1_000_000
    parts, exclusions = partitions(raw)
    if exclusions != reference["exclusions"]:
        raise ValueError("Recorded preparation differs from the baseline.")
    group_rows, conflicts, scope = scored_groups(manifest, parts)
    ambiguous_held = parts["check"]["row_fingerprint"].isin(conflicts).to_numpy()
    eligible = parts["check"].loc[~ambiguous_held]
    if set(eligible["label"]) != {"normal", "DoS"}:
        raise ValueError("The fixed eligible check needs both classes.")
    cleaned_fit = parts["fit"].loc[~parts["fit"]["row_fingerprint"].isin(conflicts)]
    if cleaned_fit["row_fingerprint"].duplicated().any():
        raise ValueError("Baseline preparation left repeated fit export rows.")
    pd.testing.assert_frame_equal(parts["fit"], cleaned_fit)
    analysis = {}

    def observe(regime, name, predict, threshold, truth, scores):
        alerts = predict(group_rows) >= threshold
        by_capture = {
            day: {"groups": int(mask.sum()), "flagged_groups": int((alerts & mask).sum())}
            for day in scope if (mask := group_rows["capture"].eq(day).to_numpy()).any()
        }
        analysis[f"{regime}/{name}"] = {
            "eligible_check": scored_metrics(eligible, truth[~ambiguous_held], scores[~ambiguous_held], threshold),
            "ambiguous_groups": by_capture,
        }

    models, weights = compare_models(parts, observe)
    if stable(models) != stable(reference["models"]) or weights != reference["relative_fit_weights_by_native_label"]:
        raise ValueError("Rerun differs from recorded non-timing baseline metrics.")
    return {
        "scope": "Identical baseline and cleaned inputs; a single deterministic paired rerun",
        "sample_sha256": reference["sample_sha256"],
        "baseline_and_cleaned_identical": True,
        "false_alert_budget": BUDGET,
        "prepared_rows": {role: len(frame) for role, frame in parts.items()},
        "manifest_row_matches_in_raw_sample": int(raw["row_fingerprint"].isin(conflicts).sum()),
        "manifest_row_matches_by_prepared_role": {
            role: int(frame["row_fingerprint"].isin(conflicts).sum()) for role, frame in parts.items()
        },
        "fit_rows_excluded_by_variant": len(parts["fit"]) - len(cleaned_fit),
        "fixed_eligible_check_rows": len(eligible),
        "fixed_eligible_native_counts": eligible["original_label"].value_counts().to_dict(),
        "ambiguous_recorded_label_counts": scope,
        "ambiguous_unique_model_vectors": len(group_rows[list(SHARED)].drop_duplicates()),
        "baseline_and_cleaned_budget_results": analysis,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sample", "baseline", "inventory", "manifest", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path.")
    result = compare(args.sample, read(args.baseline), read(args.inventory), read(args.manifest))
    result["manifest_sha256"] = file_hash(args.manifest)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()
