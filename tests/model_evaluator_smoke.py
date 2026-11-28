"""Check sealed evaluator mechanics with synthetic labels and telemetry."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from soc_acceptance import load_frozen
from soc_model_review import EXPECTED, FEATURE_ORDER, LABELS, digest, evaluate, load


def verify(directory):
    train = load("KDDTrain+.txt")
    frame = train.iloc[:len(LABELS)][FEATURE_ORDER].copy()
    frame["duration"] = range(1234567, 1234567 + len(LABELS))
    frame["label"] = LABELS
    frame["row_id"] = [f"synthetic-row-{index}" for index in range(len(LABELS))]
    frame["group_id"] = [f"synthetic-group-{index}" for index in range(len(LABELS))]
    frame["observed_at"] = "2026-11-01T00:00:00Z"
    holdout = directory / "synthetic.csv"
    frame.to_csv(holdout, index=False)
    manifest = directory / "groups.txt"
    manifest.write_text("synthetic-development-group\n", encoding="utf-8")
    evidence = ROOT / "models/soc_model_review.json"
    freeze_manifest = ROOT / "models/soc_acceptance_v1/manifest.json"
    try:
        load_frozen(freeze_manifest, "0" * 64)
    except ValueError as error:
        assert "manifest hash" in str(error)
    else:
        raise AssertionError("Unapproved freeze manifest should be rejected.")
    plan_file = directory / "plan.json"
    plan = {
        "approval_reference": "synthetic evaluator smoke only",
        "operational_basis": "exercise shape and controls",
        "provenance": "synthetic test fixture only",
        "extractor_version": "test",
        "label_protocol": "one synthetic row per class",
        "holdout_sha256": digest(holdout),
        "freeze_manifest_sha256": digest(freeze_manifest),
        "maximum_p95_latency_ms": 1000,
        "development_sha256": digest(evidence),
        "development_cutoff": "2026-10-01T00:00:00Z",
        "holdout_start": "2026-11-01T00:00:00Z",
        "holdout_end": "2026-11-02T00:00:00Z",
        "development_group_file": manifest.name,
        "development_group_sha256": digest(manifest),
        "minimum_class_support": dict.fromkeys(LABELS, 1),
        "minimum_recall": dict.fromkeys(LABELS, 1.0),
        "maximum_false_positive_rate": 0.25,
    }
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    result = evaluate(train, holdout, plan_file, evidence, freeze_manifest)
    assert sum(map(sum, result["active_baseline"]["confusion_matrix"])) == len(LABELS)
    assert result["result"]["false_positive_rate_wilson_95"] is not None
    assert not result["passes_recorded_limits"]
    assert result["class_counts"] == dict.fromkeys(LABELS, 1)
    assert sum(map(sum, result["result"]["confusion_matrix"])) == len(LABELS)
    manifest.write_text(frame["group_id"].iloc[0] + "\n", encoding="utf-8")
    plan["development_group_sha256"] = digest(manifest)
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    try:
        evaluate(train, holdout, plan_file, evidence, freeze_manifest)
    except ValueError as error:
        assert "group overlap" in str(error)
    else:
        raise AssertionError("Cross-partition group should be rejected.")
    historical = ROOT / "data/KDDTest+.txt"
    plan["holdout_sha256"] = EXPECTED[historical.name]
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    try:
        evaluate(train, historical, plan_file, evidence, freeze_manifest)
    except ValueError as error:
        assert "Historical files" in str(error)
    else:
        raise AssertionError("Historical inputs should be rejected.")
    print("Synthetic paired scoring, freeze hash rejection, group overlap rejection, and historical holdout rejection passed.")


if __name__ == "__main__":
    with TemporaryDirectory() as temporary:
        verify(Path(temporary))