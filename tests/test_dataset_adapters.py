"""Synthetic contract coverage for dataset adapters and groups."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import pandas as pd

import test_soc  # Adds the project source folder to sys.path.
from soc_multi_dataset import ADAPTERS, SHARED, clean_pool, file_hash, grouped_comparison, table_from_manifest


class DatasetAdapterTests(unittest.TestCase):
    def test_manifests_preserve_labels_and_reject_swapped_fields(self):
        with TemporaryDirectory() as directory:
            for source, (label_name, labels, columns) in ADAPTERS.items():
                with self.subTest(source=source):
                    benign = next(label for label, shared in labels.items() if shared == "normal")
                    folder = Path(directory)
                    file = folder / "fixture.csv"
                    pd.DataFrame({
                        label_name: [benign, "unknown-example"], "capture": ["a", "b"],
                        columns[0]: [300000, 1000], columns[1]: [7, 11], columns[2]: [2, 35],
                    }).to_csv(file, index=False)
                    manifest = {
                        "purpose": "development", "dataset": source, "table": file.name,
                        "sha256": file_hash(file), "version": "synthetic",
                        "terms_reference": "synthetic", "source_url": "https://example.invalid",
                        "capture_definition": "fixture groups", "equivalence_evidence": "fixture fields",
                        "group_column": "capture",
                        "features": {name: {"column": col, "unit": unit} for name, col, unit in
                                     zip(SHARED, columns, ("microseconds", "packets", "packets"))},
                    }
                    path = folder / "manifest.json"
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    table, evidence = table_from_manifest(path)
                    self.assertEqual(table["original_label"].tolist(), [benign, "unknown-example"])
                    self.assertEqual(table["label"].tolist(), ["normal", "Unknown"])
                    self.assertEqual(table["duration_seconds"].tolist(), [.3, .001])
                    self.assertEqual(evidence["group_count"], 2)
                    manifest["features"]["duration_seconds"]["column"] = columns[1]
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "feature binding"):
                        table_from_manifest(path)
                    manifest["purpose"] = "sealed_holdout"
                    path.write_text(json.dumps(manifest), encoding="utf-8")
                    with patch("soc_multi_dataset.file_hash", side_effect=AssertionError("sealed file opened")):
                        with self.assertRaisesRegex(ValueError, "development-purpose"):
                            table_from_manifest(path)

    def test_cross_capture_duplicates_and_per_source_metrics(self):
        tables = []
        for source in ("cic-ids2017", "unsw-nb15"):
            rows = []
            for capture in range(5):
                for offset, label in enumerate(("normal", "DoS", "Probe")):
                    rows.append({
                        "dataset": source, "group": str(capture), "label": label,
                        "duration_seconds": 1 + capture + offset * 10 + len(tables) / 5,
                        "forward_packets": 5 + offset, "reverse_packets": 9 + capture,
                    })
            tables.append(pd.DataFrame(rows))
        duplicate = tables[0].iloc[[0]].assign(dataset="unsw-nb15", group="99")
        contaminated = [tables[0], pd.concat([tables[1], duplicate], ignore_index=True)]
        self.assertEqual(len(clean_pool(contaminated)), 29)
        report = grouped_comparison(tables)
        self.assertEqual(set(report["by_source"]), {"cic-ids2017", "unsw-nb15"})
        for results in report["by_source"].values():
            self.assertFalse(set(results["fit_group_hashes"]).intersection(results["evaluation_group_hashes"]))
            for name in ("within_source", "pooled", "unseen_source"):
                matrix = results[name]["confusion_matrix"]
                self.assertEqual(sum(map(sum, matrix)), 3)