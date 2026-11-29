"""Local, deterministic tests for modern tuning and family accounting."""
import unittest

import numpy as np
import pandas as pd

import test_soc  # Sets the shared source import path.
from soc_flow_range import advisory_overlap, outside_training, range_summary, training_bounds
from soc_modern_compare import chronological_partitions, metrics, operating_points


class ModernComparisonTests(unittest.TestCase):
    def test_tied_scores_do_not_break_tuning_false_alert_budget(self):
        truth = np.array([0, 0, 1, 1])
        scores = np.array([.95, .1, .95, .55])
        policies, fpr, recall, thresholds = operating_points(scores, truth)
        self.assertTrue(np.isinf(thresholds[policies["budget_matched"]]))
        self.assertEqual(fpr[policies["budget_matched"]], 0)
        self.assertEqual(recall[policies["recall_matched"]], 1)
        self.assertEqual(fpr[policies["recall_matched"]], .5)

    def test_native_labels_are_only_scored_at_the_shared_granularity(self):
        data = pd.DataFrame({"label": ["normal", "normal", "DoS", "DoS"],
                             "original_label": ["Benign", "Benign", "subtype-a", "subtype-b"]})
        result = metrics(data, np.array([0, 0, 1, 1]), np.array([.4, .9, .7, .1]), .5)
        self.assertEqual(result["confusion_matrix_normal_dos"], [[1, 1], [1, 1]])
        self.assertEqual(result["per_family"]["DoS"]["precision"], .5)
        self.assertEqual(result["false_alerts_per_10000_normal"], 5000)
        self.assertEqual(result["by_native_label"]["subtype-a"]["shared_task_recall"], 1)
        self.assertEqual(result["by_native_label"]["subtype-b"]["shared_task_recall"], 0)

    def test_later_duplicates_do_not_change_earlier_fit_or_tune_rows(self):
        data = pd.DataFrame({
            "dataset": ["cse-cic-ids2018"] * 9,
            "group": ["2018-02-15"] * 2 + ["2018-02-16"] * 3 + ["2018-02-21"] * 4,
            "label": ["normal", "DoS", "normal", "DoS", "normal", "normal", "DoS", "DoS", "DoS"],
            "duration_seconds": [1, 2, 3, 4, 1, 5, 6, 4, 2],
            "forward_packets": [10] * 9,
            "reverse_packets": [10] * 9,
        })
        parts, audit = chronological_partitions(data)
        self.assertEqual(parts["fit"]["duration_seconds"].tolist(), [1, 2])
        self.assertEqual(parts["tune"]["duration_seconds"].tolist(), [3, 4])
        self.assertEqual(parts["check"]["duration_seconds"].tolist(), [5, 6])
        self.assertEqual(audit["2018-02-16"]["earlier_capture_exact_matches_excluded"], 1)
        self.assertEqual(audit["2018-02-21"]["earlier_capture_exact_matches_excluded"], 2)

    def test_range_evidence_preserves_values_and_counts_an_observation_once(self):
        features = ["duration_seconds", "forward_packets", "reverse_packets"]
        fit = pd.DataFrame([[0, 1, 0], [5, 10, 3]], columns=features)
        check = pd.DataFrame([[0, 1, 0], [5, 10, 3], [8, 12, 3], [4, 0, 4]], columns=features)
        original = check.copy(deep=True)
        bounds = training_bounds(fit)
        outside = outside_training(check, bounds)
        result = range_summary(check, bounds, outside)
        self.assertEqual(outside.any(axis=1).tolist(), [False, False, True, True])
        self.assertEqual(result["advisory_observations"], 2)
        self.assertEqual(result["outside_by_feature"], dict(zip(features, [1, 2, 1])))
        self.assertEqual(result["example_outside_values"]["forward_packets"], {
            "value": 12.0, "unit": "packets", "training_min": 1.0, "training_max": 10.0,
        })
        self.assertEqual(advisory_overlap(outside.any(axis=1).to_numpy(), np.array([True, False, True, False])), {
            "same_observation_as_attack_alert": 1, "advisory_without_attack_alert": 1,
        })
        pd.testing.assert_frame_equal(check, original)
