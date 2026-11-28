"""Fixture-only QA for the expanded source and correlation contracts."""
from collections import Counter
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from soc_runtime import create_app, replay
from telemetry_store import Conflict

FIXTURE = ROOT / "data/telemetry_endpoint_email_egress_cloud.jsonl"
EXPECTED = {
    "malware": 1, "ransomware": 1, "endpoint_privilege": 1, "lateral_movement": 1,
    "phishing": 1, "unusual_egress": 2, "cloud_identity": 1, "cloud_privilege": 1,
}
BENIGN = {"eb0", "eb1", "eb2", "eb3", "m2", "g3", "c3", "c4"}


class ExtendedTelemetry(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "fixture.sqlite3"
        self.records = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
        self.sources = {
            row["source"]: {"type": row["type"], "token": "disposable-token-" + row["source"]}
            for row in self.records
        }
        settings = patch.dict(os.environ, {
            "SENTINEL_READ_TOKEN": "disposable-read", "SENTINEL_INGEST_TOKEN": "disposable-legacy",
            "SENTINEL_SOURCES_JSON": json.dumps(self.sources),
        })
        settings.start()
        self.addCleanup(settings.stop)
        self.app = create_app(self.path, (None, {}))
        self.client = self.app.test_client()
        self.read = {"Authorization": "Bearer disposable-read"}

    def submit(self, row, authorized=True):
        headers = {"Authorization": "Bearer " + self.sources[row["source"]]["token"]} if authorized else {}
        return self.client.post("/soc/api/telemetry", json=row, headers=headers)

    def incidents(self, client=None):
        response = (client or self.client).get("/soc/api/incidents", headers=self.read)
        self.assertEqual(response.status_code, 200)
        return response.json["incidents"]

    def test_rules_out_of_order_and_persistence(self):
        for row in self.records:
            if row["event_id"] in BENIGN:
                self.assertEqual(self.submit(row).status_code, 201)
        self.assertEqual(self.incidents(), [])
        for row in reversed(self.records):
            if row["event_id"] in BENIGN:
                continue
            self.assertEqual(self.submit(row, authorized=False).status_code, 401)
            broken = deepcopy(row)
            del broken["fields"][next(iter(broken["fields"]))]
            self.assertEqual(self.submit(broken).status_code, 400, row["event_id"])
            first = self.submit(row)
            self.assertEqual(first.status_code, 201, first.json)
            retry = self.submit(row)
            self.assertEqual(retry.status_code, 200, retry.json)
            self.assertEqual(first.json["id"], retry.json["id"])
            if row["event_id"] == "g2":
                self.assertNotIn("unusual_egress", {item["rule"] for item in self.incidents()})
        reopened = create_app(self.path, (None, {})).test_client()
        incidents = self.incidents(reopened)
        self.assertEqual({item["rule"]: item["evidence_count"] for item in incidents}, EXPECTED)
        self.assertEqual(Counter(item["rule"] for item in incidents), dict.fromkeys(EXPECTED, 1))
        with patch("soc_runtime.time.time", return_value=4_000_000_000):
            states = reopened.get("/soc/api/coverage", headers=self.read).json["sources"]
        self.assertTrue(all(item["connection_status"] == "stale" for item in states))
        self.assertEqual(len(states), 4)

    def test_fixture_coverage_and_atomic_replay_conflict(self):
        with patch("soc_runtime.load_runtime_classifier", return_value=(None, {})):
            self.assertEqual(replay(self.path, FIXTURE), {"accepted": 17, "duplicates": 0})
            self.assertEqual(replay(self.path, FIXTURE), {"accepted": 0, "duplicates": 17})
            new = {**self.records[0], "event_id": "should-roll-back"}
            changed = deepcopy(self.records[0])
            changed["fields"]["severity"] = "medium"
            conflicting = self.path.with_suffix(".jsonl")
            conflicting.write_text("\n".join(map(json.dumps, (new, changed))), encoding="utf-8")
            with self.assertRaises(Conflict):
                replay(self.path, conflicting)
        result = self.client.get("/soc/api/telemetry", headers=self.read).json
        self.assertEqual(result["total"], 17)
        coverage = self.client.get("/soc/api/coverage", headers=self.read).json
        self.assertEqual({item["rule"] for item in coverage["families"] if item["fixture_verified"]}, set(EXPECTED))
        self.assertFalse(any(item["representative_verified"] for item in coverage["families"]))