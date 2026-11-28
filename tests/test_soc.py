import json
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from soc import COOKIE, FEATURES, create_app, database, digest, load_classifier, set_account

PASSWORD = "disposable-test-password"
API = "/soc/api"


def sample():
    values = json.loads((ROOT / "data/verified_samples.json").read_text(encoding="utf-8"))
    features = {name: values["normal"]["features"][name] for name in FEATURES}
    mappings = json.loads((ROOT / "data/feature_mappings.json").read_text(encoding="utf-8"))
    for name in ("protocol_type", "service", "flag"):
        features[name] = mappings[name][int(features[name])]
    return features


class SentinelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.classifier = load_classifier()

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "events.sqlite3"
        self.app = create_app(self.path, self.classifier)
        self.client = self.app.test_client()
        for name in ("analyst", "viewer"):
            set_account(self.path, name, PASSWORD, name)

    def login(self, username="analyst", client=None):
        return (client or self.client).post(API + "/login", json={"username": username, "password": PASSWORD})

    def submit(self, features=None, **kwargs):
        return self.client.post(API + "/events", json={"features": features if features is not None else sample()}, **kwargs)

    def test_vertical_slice_and_restart(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/ready").status_code, 200)
        self.assertEqual(self.login().status_code, 200)
        response = self.submit()
        self.assertEqual(response.status_code, 201, response.json)
        event_id = response.json["id"]
        details = f"{API}/events/{event_id}"
        self.assertEqual(self.client.post(details + "/reviews", json={"verdict": "confirmed", "note": "Checked"}).status_code, 201)
        reopened = create_app(self.path, self.classifier).test_client()
        self.assertEqual(self.login(client=reopened).status_code, 200)
        event = reopened.get(details).json
        self.assertEqual(event["features"], sample())
        self.assertEqual(event["reviews"][0]["analyst"], "analyst")
        self.assertEqual(event["label"], "normal")
        self.assertEqual(reopened.get(API + "/events?label=normal&limit=1").json["total"], 1)

    def test_idempotency_and_concurrent_reviews(self):
        self.login()
        headers = {"Idempotency-Key": "test-record"}
        original = self.submit(headers=headers)
        repeated = self.submit(headers=headers)
        self.assertEqual((original.status_code, repeated.status_code), (201, 200))
        self.assertEqual(original.json, repeated.json)
        with patch("soc.load_classifier", side_effect=FileNotFoundError):
            degraded = create_app(self.path).test_client()
        self.login(client=degraded)
        retry = degraded.post(API + "/events", json={"features": sample()}, headers=headers)
        self.assertEqual(retry.json, original.json)
        self.assertEqual(self.submit(dict(sample(), duration=1), headers=headers).status_code, 409)
        cookie = self.client.get_cookie(COOKIE).value
        details = f"{API}/events/{original.json['id']}"

        def review(number):
            client = self.app.test_client()
            client.set_cookie(COOKIE, cookie)
            return client.post(details + "/reviews", json={"verdict": "confirmed", "note": str(number)}).status_code

        with ThreadPoolExecutor(max_workers=4) as executor:
            self.assertEqual(list(executor.map(review, range(8))), [201] * 8)
        self.assertEqual(len(self.client.get(details).json["reviews"]), 8)

    def test_backup_rollback_and_lock_recovery(self):
        self.login()
        with self.assertRaises(RuntimeError), database(self.path) as connection:
            connection.execute("UPDATE accounts SET role='viewer' WHERE username='analyst'")
            raise RuntimeError("rollback")
        self.assertEqual(self.client.get(API + "/session").json["role"], "analyst")
        first = self.submit()
        self.assertEqual(first.status_code, 201)
        with database(self.path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            self.assertEqual(self.submit().status_code, 503)
        restored_path = self.path.with_name("restored.db")
        with database(self.path) as source, database(restored_path) as restored:
            source.backup(restored)
        clone = create_app(restored_path, self.classifier).test_client()
        self.login(client=clone)
        self.assertEqual(clone.get(API + "/events").json["total"], 1)
        self.assertEqual(self.submit().status_code, 201)

    def test_session_roles_expiry_and_revocation(self):
        self.assertEqual(self.client.get(API + "/events").status_code, 401)
        self.assertEqual(self.login("viewer").status_code, 200)
        self.assertEqual(self.submit().status_code, 403)
        self.assertEqual(self.client.post(API + "/events/1/reviews", json={"verdict": "confirmed", "note": ""}).status_code, 403)
        self.assertEqual(self.client.get(API + "/events").status_code, 200)
        self.login()
        cookie = self.client.get_cookie(COOKIE)
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, "Strict")
        with database(self.path) as connection:
            connection.execute("UPDATE sessions SET expires=? WHERE digest=?", (int(time.time()) - 1, digest(cookie.value)))
        self.assertEqual(self.client.get(API + "/session").status_code, 401)
        self.login()
        cookie = self.client.get_cookie(COOKIE).value
        self.assertEqual(self.client.post(API + "/logout").status_code, 200)
        self.client.set_cookie(COOKIE, cookie)
        self.assertEqual(self.client.get(API + "/session").status_code, 401)
        self.login()
        set_account(self.path, "analyst", "new-disposable-password", "analyst")
        self.assertEqual(self.client.get(API + "/session").status_code, 401)

    def test_throttle_origin_and_scoped_rotation(self):
        self.assertEqual(self.client.post(API + "/login", json={}, headers={"Origin": "https://example.invalid"}).status_code, 403)
        for _ in range(10):
            self.assertEqual(self.client.post(API + "/login", json={"username": "analyst", "password": "wrong"}).status_code, 401)
        self.assertEqual(self.login().status_code, 429)
        read = {"Authorization": "Bearer test-read"}
        ingest = {"Authorization": "Bearer test-ingest"}
        with patch.dict(os.environ, SENTINEL_READ_TOKEN="test-read", SENTINEL_INGEST_TOKEN="test-ingest"):
            self.assertEqual(self.client.get(API + "/events", headers=read).status_code, 200)
            self.assertEqual(self.client.get(API + "/events", headers=ingest).status_code, 401)
            self.assertEqual(self.submit(headers=read).status_code, 401)
            self.assertEqual(self.submit(headers=ingest).status_code, 201)
            self.assertEqual(self.client.post(API + "/events/1/reviews", headers=ingest, json={}).status_code, 401)
            with patch.dict(os.environ, SENTINEL_READ_TOKEN="test-rotated"):
                self.assertEqual(self.client.get(API + "/events", headers=read).status_code, 401)

    def test_validation_and_degraded_classifier(self):
        self.assertEqual(len(FEATURES), 41)
        self.login()
        for invalid in (
            {}, dict(sample(), extra=1), dict(sample(), service="unknown-test"),
            dict(sample(), duration=-1), dict(sample(), duration=1.5),
            dict(sample(), duration=True), dict(sample(), duration="1"),
            dict(sample(), duration=float("inf")), dict(sample(), duration=float("nan")),
        ):
            self.assertEqual(self.submit(invalid).status_code, 400)
        self.assertEqual(self.client.post(API + "/events", data=b"x" * 17000, content_type="application/json").status_code, 413)
        self.assertEqual(self.client.get(API + "/events?limit=0").status_code, 400)
        self.assertEqual(self.client.get(API + "/events/99999999999999999999").status_code, 404)
        with patch("soc.load_classifier", side_effect=FileNotFoundError("private-test-path")):
            degraded = create_app(self.path)
        with self.assertLogs(degraded.logger, level="ERROR") as logs:
            self.assertEqual(degraded.test_client().get("/ready").status_code, 503)
            broken = create_app(self.path, (lambda _: 1 / 0, self.classifier[1]))
            client = broken.test_client()
            self.login(client=client)
            self.assertEqual(client.post(API + "/events", json={"features": sample()}).status_code, 503)
        self.assertNotIn("private-test-path", " ".join(logs.output))