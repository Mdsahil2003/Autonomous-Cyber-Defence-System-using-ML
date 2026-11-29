"""Verify human review and deduplication independently of classifier quality."""
import unittest

from test_soc import sample
from test_telemetry import API, READ
import test_telemetry


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        # Reuse disposable source and account provisioning from the telemetry QA suite.
        self.contract = test_telemetry.TelemetryTests()
        self.contract.setUp()
        self.addCleanup(self.contract.doCleanups)
        from soc_runtime import create_app

        raw_categories = {name: {sample()[name]} for name in ("protocol_type", "service", "flag")}
        def predict(features):
            outcome, confidence = {0: ("normal", .99), 1: ("R2L", .42), 2: ("U2R", .63)}[int(features["duration"])]
            return {"prediction": outcome, "confidence": confidence, "model_version": "advisory-fixture"}
        self.app = create_app(self.contract.path, (predict, raw_categories))
        self.client = self.app.test_client()

    def submit(self, event_id, duration=None, seconds="10", peer="192.0.2.51"):
        fields = {"peer": peer, "packets": 1, "destination_ports": [443]}
        if duration is not None:
            features = sample()
            features["duration"] = duration
            fields["features"] = features
        record = self.contract.record(event_id=event_id, fields=fields)
        record["observed_at"] = "2026-11-10T13:00:" + seconds + "Z"
        return self.contract.send(record, client=self.client)

    def test_normal_and_missing_evidence_then_rare_review(self):
        self.assertEqual(self.client.get(API + "/advisories").status_code, 401)
        for index in range(10):
            self.assertEqual(self.submit(f"normal-{index}", 0).status_code, 201)
        self.assertEqual(self.submit("missing").status_code, 201)
        self.assertEqual(self.client.get(API + "/advisories", headers=READ).json["total"], 0)

        self.assertEqual(self.submit("rare-first", 1, seconds="20").status_code, 201)
        self.assertEqual(self.submit("rare-first", 1, seconds="20").status_code, 200)
        self.assertEqual(self.submit("rare-earlier", 2, seconds="03").status_code, 201)
        response = self.client.get(API + "/advisories", headers=READ)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["total"], 1)
        advisory = response.json["advisories"][0]
        self.assertEqual(advisory["rare_families"], ["U2R", "R2L"])
        self.assertEqual(advisory["observed_at"], "2026-11-10T13:00:20.000000Z")
        self.assertTrue(advisory["weak_model_evidence"])
        self.assertTrue(advisory["mixed_classifications"])
        self.assertTrue(advisory["review_required"])
        self.assertEqual(advisory["validation"], "limited")
        route = f"{API}/advisories/{advisory['id']}"
        detail = self.client.get(route, headers=READ).json
        self.assertEqual(detail["evidence_total"], 12)
        self.assertEqual(len(detail["evidence"]), 12)
        self.assertTrue(all(item["model_version"] == "advisory-fixture" for item in detail["evidence"]))

        review = {"verdict": "needs_follow_up", "note": "Synthetic analyst check"}
        self.assertEqual(self.client.post(route + "/reviews", json=review, headers=READ).status_code, 401)
        self.contract.login("telemetry-viewer", self.client)
        self.assertEqual(self.client.post(route + "/reviews", json=review).status_code, 403)
        analyst = self.app.test_client()
        self.contract.login("telemetry-analyst", analyst)
        self.assertEqual(analyst.post(route + "/reviews", json=review).status_code, 201)

        from soc_runtime import create_app
        restarted = create_app(self.contract.path, (None, {})).test_client()
        result = restarted.get(route, headers=READ).json
        self.assertEqual(result["review_status"], "needs_follow_up")
        self.assertEqual(result["reviews"][0]["analyst"], "telemetry-analyst")
        self.assertEqual(restarted.get(API + "/advisories", headers=READ).json["total"], 1)
    def test_benign_lookalike_stays_in_human_review(self):
        # This fixture has benign ground truth and the fake classifier makes one weak R2L error.
        self.assertEqual(self.submit("benign-lookalike", 1).status_code, 201)
        results = self.client.get(API + "/advisories", headers=READ).json
        self.assertEqual(results["total"], 1)
        advisory = results["advisories"][0]
        self.assertTrue(advisory["weak_model_evidence"])
        self.assertEqual(advisory["review_status"], "unreviewed")
        self.contract.login("telemetry-analyst", self.client)
        route = f"{API}/advisories/{advisory['id']}"
        self.assertEqual(self.client.post(route + "/reviews", json={
            "verdict": "false_positive", "note": "Benign fixture"
        }).status_code, 201)
        self.assertEqual(self.client.get(route, headers=READ).json["review_status"], "false_positive")
    def test_evidence_limit_keeps_rare_prediction_visible(self):
        for index in range(101):
            self.assertEqual(self.submit(f"prior-normal-{index}", 0).status_code, 201)
        self.assertEqual(self.submit("rare-evidence", 1, seconds="59").status_code, 201)
        advisory = self.client.get(API + "/advisories", headers=READ).json["advisories"][0]
        result = self.client.get(f"{API}/advisories/{advisory['id']}", headers=READ).json
        self.assertEqual(result["evidence_total"], 102)
        self.assertEqual(len(result["evidence"]), 100)
        self.assertEqual(result["evidence"][0]["event_id"], "rare-evidence")