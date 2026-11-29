"""Contract and persistence coverage for passive SOC telemetry."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_soc import API, PASSWORD
from soc import set_account
from soc_runtime import create_app


SOURCES = {
    "fixture-net": {"type": "network", "token": "disposable-network-token-123"},
    "fixture-auth": {"type": "auth", "token": "disposable-auth-token-123"},
    "fixture-web": {"type": "web", "token": "disposable-web-token-123"},
}
READ = {"Authorization": "Bearer disposable-read-token-123"}
PATH = API + "/telemetry"


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "telemetry.sqlite3"
        environment = patch.dict(os.environ, {
            "SENTINEL_SOURCES_JSON": json.dumps(SOURCES),
            "SENTINEL_READ_TOKEN": "disposable-read-token-123",
            "SENTINEL_INGEST_TOKEN": "disposable-legacy-token-123",
            "SENTINEL_SECURE_COOKIE": "0",
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.classifier = (lambda features: {}, {})
        self.app = create_app(self.path, self.classifier)
        self.client = self.app.test_client()
        self.observed = datetime.now(timezone.utc).isoformat(timespec="seconds")
        set_account(self.path, "telemetry-viewer", PASSWORD, "viewer")
        set_account(self.path, "telemetry-analyst", PASSWORD, "analyst")

    def record(self, source="fixture-net", event_id="network-1", fields=None):
        return {
            "schema_version": 1,
            "source": source,
            "event_id": event_id,
            "type": SOURCES[source]["type"],
            "observed_at": self.observed,
            "fields": fields if fields is not None else {
                "peer": "192.0.2.10", "packets": 6000, "destination_ports": list(range(1, 12)),
            },
        }

    def send(self, record, source="fixture-net", client=None):
        headers = {"Authorization": "Bearer " + SOURCES[source]["token"]}
        return (client or self.client).post(PATH, json=record, headers=headers)

    def login(self, username, client=None):
        response = (client or self.client).post(
            API + "/login", json={"username": username, "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 200, response.json)

    def test_structured_diagnostics_redaction_and_detection_rollback(self):
        row = self.record(event_id="redaction-canary-event")
        with self.assertLogs("sentinel.telemetry", level="INFO") as captured:
            with patch("telemetry_store.correlation", side_effect=sqlite3.OperationalError("private-canary")):
                failed = self.send(row)
            self.assertEqual(failed.status_code, 503)
            self.assertEqual(self.client.get(PATH, headers=READ).json["total"], 0)
            self.assertEqual(self.send(row).status_code, 201)
            self.assertEqual(self.send(row).status_code, 200)
            self.assertEqual(self.send(dict(row, fields={})).status_code, 400)
        events = [json.loads(record.getMessage()) for record in captured.records]
        self.assertEqual(events, [
            {"event": "detection_failed", "status": 503},
            {"event": "ingest_failed", "status": 503},
            {"event": "accepted", "status": 201},
            {"event": "duplicate_suppressed", "status": 200},
            {"event": "rejected", "status": 400},
        ])
        for secret in ("private-canary", "redaction-canary-event", SOURCES["fixture-net"]["token"], "192.0.2.10"):
            self.assertTrue(all(secret not in line for line in captured.output))

    def test_scope_schema_and_no_partial_writes(self):
        valid = self.record()
        self.assertEqual(self.client.get(PATH).status_code, 401)
        for headers in ({}, READ, {"Authorization": "Bearer disposable-legacy-token-123"}):
            self.assertEqual(self.client.post(PATH, json=valid, headers=headers).status_code, 401)
        self.assertIn(self.send(valid, "fixture-web").status_code, (401, 403))
        self.assertEqual(self.client.get(PATH, headers={
            "Authorization": "Bearer " + SOURCES["fixture-net"]["token"],
        }).status_code, 401)
        self.login("telemetry-viewer")
        self.assertEqual(self.client.get(PATH).status_code, 200)
        self.assertIn(self.client.post(PATH, json=valid).status_code, (401, 403))
        self.login("telemetry-analyst")
        self.assertIn(self.client.post(PATH, json=valid).status_code, (401, 403))

        invalid = (
            dict(valid, schema_version=True), dict(valid, schema_version=2),
            dict(valid, observed_at="invalid"), dict(valid, extra=True),
            dict(valid, fields=dict(valid["fields"], packets=-1)),
            dict(valid, fields=dict(valid["fields"], packets=True)),
            dict(valid, fields=dict(valid["fields"], destination_ports=[5, 5])),
            dict(valid, fields=dict(valid["fields"], destination_ports=[0])),
            dict(valid, fields=dict(valid["fields"], destination_ports=[65536])),
        )
        for record in invalid:
            with self.subTest(record=record):
                self.assertEqual(self.send(record).status_code, 400)
        self.assertEqual(self.client.get(PATH, headers=READ).json["total"], 0)
        self.assertEqual(self.client.get(PATH + "?limit=0", headers=READ).status_code, 400)

    def test_idempotency_concurrency_and_restart(self):
        record = self.record()
        with ThreadPoolExecutor(max_workers=4) as executor:
            replies = list(executor.map(
                lambda _: self.send(record, client=self.app.test_client()), range(4),
            ))
        self.assertEqual(sorted(reply.status_code for reply in replies), [200, 200, 200, 201])
        conflict = self.record(fields=dict(record["fields"], packets=9000))
        self.assertEqual(self.send(conflict).status_code, 409)
        second = self.record(event_id="network-2")
        self.assertEqual(self.send(second).status_code, 201)
        reopened = create_app(self.path, self.classifier).test_client()
        result = reopened.get(PATH + "?limit=1", headers=READ)
        self.assertEqual(result.status_code, 200, result.json)
        self.assertEqual(result.json["total"], 2)
        self.assertEqual(len(result.json["events"]), 1)
        self.assertEqual(result.json["events"][0]["event_id"], "network-2")
        self.assertEqual(self.send(record, client=reopened).status_code, 200)



    def incident_queue(self, client=None):
        response = (client or self.client).get(API + "/incidents", headers=READ)
        self.assertEqual(response.status_code, 200, response.json)
        return response.json["incidents"]

    def test_network_window_and_attributed_review(self):
        first = self.record()
        second = self.record(
            event_id="network-2",
            fields={"peer": "192.0.2.10", "packets": 4000, "destination_ports": list(range(12, 21))},
        )
        self.assertEqual(self.send(first).status_code, 201)
        self.assertEqual(self.incident_queue(), [])
        self.assertEqual(self.send(second).status_code, 201)
        incidents = self.incident_queue()
        self.assertCountEqual([item["rule"] for item in incidents], ["dos", "recon"])
        for incident in incidents:
            self.assertEqual(incident["source"], "fixture-net")
            self.assertEqual(incident["entity"], "192.0.2.10")
            self.assertEqual(incident["evidence_count"], 2)
            self.assertEqual(incident["mode"], "live")

        details = API + "/incidents/" + str(incidents[0]["id"])
        response = self.client.get(details, headers=READ)
        self.assertEqual(response.status_code, 200, response.json)
        self.assertTrue(response.json["reason"])
        self.assertEqual(len(response.json["evidence"]), 2)
        payload = {"verdict": "confirmed", "note": "Synthetic telemetry checked"}
        self.assertIn(self.client.post(details + "/reviews", json=payload, headers=READ).status_code, (401, 403))
        self.login("telemetry-viewer")
        self.assertEqual(self.client.post(details + "/reviews", json=payload).status_code, 403)
        self.login("telemetry-analyst")
        self.assertEqual(self.client.post(details + "/reviews", json=payload).status_code, 201)
        reopened = create_app(self.path, self.classifier).test_client()
        reviews = reopened.get(details, headers=READ).json["reviews"]
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["analyst"], "telemetry-analyst")
        self.assertEqual(reviews[0]["verdict"], "confirmed")

    def test_auth_and_web_rules_and_live_coverage(self):
        coverage_path = API + "/coverage"

        def coverage():
            result = self.client.get(coverage_path, headers=READ)
            self.assertEqual(result.status_code, 200, result.json)
            return result.json

        initial = coverage()
        before = {item["source"]: item["connection_status"] for item in initial["sources"]}
        self.assertEqual(before, dict.fromkeys(SOURCES, "awaiting"))
        self.assertCountEqual(
            [item["rule"] for item in initial["families"] if item["source"] in {"network", "auth", "web"}],
            ["dos", "recon", "repeated_failures", "suspicious_signin", "suspicious_web"],
        )
        self.assertTrue(all(not item["representative_verified"] for item in initial["families"]))

        for counter in range(5):
            record = self.record("fixture-auth", f"auth-{counter}", {
                "account": "synthetic-account", "outcome": "failure", "risk": "normal",
            })
            self.assertEqual(self.send(record, "fixture-auth").status_code, 201)
            if counter < 4:
                self.assertEqual(self.incident_queue(), [])
        self.assertEqual(self.send(self.record("fixture-auth", "auth-5", {
            "account": "synthetic-account", "outcome": "success", "risk": "elevated",
        }), "fixture-auth").status_code, 201)
        for counter, action in enumerate(("allowed", "blocked")):
            self.assertEqual(self.send(self.record("fixture-web", f"web-{counter}", {
                "client": "198.51.100.15", "action": action, "signal": "flagged",
            }), "fixture-web").status_code, 201)

        incidents = self.incident_queue()
        self.assertCountEqual(
            [item["rule"] for item in incidents],
            ["repeated_failures", "suspicious_signin", "suspicious_web"],
        )
        after = {item["source"]: item["connection_status"] for item in coverage()["sources"]}
        self.assertEqual(after, {"fixture-auth": "connected", "fixture-web": "connected", "fixture-net": "awaiting"})



    def test_replay_isolation_and_stale_connection(self):
        from soc_runtime import replay

        path = self.path.with_name("fixture.ndjson")
        record = self.record("fixture-web", "shared-id", {
            "client": "203.0.113.17", "action": "blocked", "signal": "flagged",
        })
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        with patch("soc_runtime.load_runtime_classifier", return_value=self.classifier):
            self.assertEqual(replay(self.path, path), {"accepted": 1, "duplicates": 0})
            self.assertEqual(replay(self.path, path), {"accepted": 0, "duplicates": 1})
        coverage_path = API + "/coverage"
        before = self.client.get(coverage_path, headers=READ).json
        self.assertCountEqual(
            [item["connection_status"] for item in before["sources"] if item["source"] == "fixture-web"],
            ["awaiting", "fixture_only"],
        )
        self.assertIn("suspicious_web", [item["rule"] for item in before["families"] if item["fixture_verified"]])
        self.assertEqual(self.send(record, "fixture-web").status_code, 201)
        incidents = self.incident_queue()
        self.assertCountEqual([item["mode"] for item in incidents], ["fixture", "live"])
        self.assertEqual(self.client.get(API + "/incidents?mode=fixture", headers=READ).json["total"], 1)
        self.assertEqual(self.client.get(API + "/incidents?mode=live", headers=READ).json["total"], 1)
        self.assertEqual(self.client.get(API + "/incidents?mode=unknown", headers=READ).status_code, 400)
        with patch("soc_runtime.time.time", return_value=datetime.now(timezone.utc).timestamp() + 901):
            coverage = self.client.get(coverage_path, headers=READ).json
        self.assertCountEqual(
            [item["connection_status"] for item in coverage["sources"] if item["source"] == "fixture-web"],
            ["stale", "fixture_only"],
        )

    def test_network_feature_validation_and_degraded_model(self):
        from test_soc import sample
        from unittest.mock import Mock

        raw = sample()
        categories = {name: {raw[name]} for name in ("protocol_type", "service", "flag")}
        predictor = Mock(return_value={"prediction": "normal", "confidence": 0.8, "model_version": "qa"})
        client = create_app(self.path, (predictor, categories)).test_client()
        record = self.record()
        record["fields"]["features"] = raw
        incomplete = dict(record, fields=dict(record["fields"], features={"duration": 1}))
        self.assertEqual(self.send(incomplete, client=client).status_code, 400)
        original = self.send(record, client=client)
        self.assertEqual(original.status_code, 201, original.json)
        self.assertEqual(original.json["classification"]["model_version"], "qa")
        self.assertEqual(self.send(record, client=client).status_code, 200)
        predictor.assert_called_once_with(raw)
        degraded_client = create_app(self.path, (None, categories)).test_client()
        unavailable = self.send(dict(record, event_id="network-model-unavailable"), client=degraded_client)
        self.assertEqual(unavailable.status_code, 201, unavailable.json)
        self.assertEqual(unavailable.json["classification"], {"status": "unavailable"})



    def test_correlation_stays_within_peer_and_utc_bucket(self):
        first = dict(self.record(), observed_at="2026-11-28T10:04:59Z")
        half = {"peer": "192.0.2.10", "packets": 5000, "destination_ports": list(range(12, 21))}
        after_boundary = dict(self.record(event_id="network-2", fields=half), observed_at="2026-11-28T10:05:00Z")
        different_peer = dict(
            self.record(event_id="network-3", fields=dict(half, peer="192.0.2.11")),
            observed_at="2026-11-28T10:04:59Z",
        )
        for record in (first, after_boundary, different_peer):
            self.assertEqual(self.send(record).status_code, 201)
        self.assertEqual(self.incident_queue(), [])

        same_window = dict(self.record(event_id="network-4", fields=half), observed_at="2026-11-28T11:04:58+01:00")
        self.assertEqual(self.send(same_window).status_code, 201)
        incidents = self.incident_queue()
        self.assertCountEqual([item["rule"] for item in incidents], ["dos", "recon"])
        for incident in incidents:
            response = self.client.get(API + "/incidents/" + str(incident["id"]), headers=READ)
            self.assertCountEqual([item["event_id"] for item in response.json["evidence"]], ["network-1", "network-4"])

