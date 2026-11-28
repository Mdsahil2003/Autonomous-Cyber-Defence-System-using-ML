"""Local analyst workspace and authenticated telemetry API."""
import argparse
from contextlib import contextmanager
from functools import wraps
from getpass import getpass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from urllib.parse import urlsplit

from flask import Flask, abort, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
FEATURES = json.loads((ROOT / "models/feature_order.json").read_text(encoding="utf-8"))
LABELS = {"normal", "DoS", "Probe", "R2L", "U2R"}
VERDICTS = {"confirmed", "false_positive", "needs_follow_up"}
CATEGORICAL = {"protocol_type", "service", "flag"}
COOKIE = "sentinel_session"
SESSION_TTL = 3600
THROTTLE_WINDOW = 300
DUMMY_HASH = generate_password_hash(secrets.token_hex(32))

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('analyst', 'viewer'))
);
CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES accounts(username),
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    client TEXT NOT NULL,
    attempted INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_attempts_client ON login_attempts(client, attempted);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    submitted_by TEXT NOT NULL,
    idempotency_key TEXT,
    features TEXT NOT NULL,
    label TEXT NOT NULL,
    confidence REAL NOT NULL,
    model_version TEXT NOT NULL,
    UNIQUE (submitted_by, idempotency_key)
);
CREATE INDEX IF NOT EXISTS events_label_id ON events(label, id DESC);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL REFERENCES events(id),
    analyst TEXT NOT NULL REFERENCES accounts(username),
    verdict TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS reviews_event ON reviews(event_id, id);
"""


@contextmanager
def database(path):
    connection = sqlite3.connect(path, timeout=3)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            yield connection
    finally:
        connection.close()


def init_db(path):
    with database(path) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(SCHEMA)


def set_account(path, username, password, role):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", username):
        raise ValueError("Use 1–64 letters, numbers, dots, underscores, or hyphens.")
    if not 12 <= len(password) <= 128:
        raise ValueError("Use a password between 12 and 128 characters.")
    if role not in {"analyst", "viewer"}:
        raise ValueError("Choose analyst or viewer.")
    with database(path) as connection:
        connection.execute(
            """INSERT INTO accounts VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,
            role=excluded.role""",
            (username, generate_password_hash(password), role),
        )
        connection.execute("DELETE FROM sessions WHERE username=?", (username,))


def load_classifier():
    from deploy import (
        _get_mapping_list, _predict_payload, enc_flag, enc_protocol, enc_service,
        feature_order,
    )

    if FEATURES != feature_order or len(set(FEATURES)) != 41:
        raise ValueError("Model feature order mismatch.")
    categories = {
        name: set(_get_mapping_list(name, encoder))
        for name, encoder in (
            ("protocol_type", enc_protocol), ("service", enc_service), ("flag", enc_flag)
        )
    }
    return _predict_payload, categories


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def create_app(db_path=None, classifier=None):
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    db_path = Path(db_path or os.getenv("SENTINEL_DB_PATH", ROOT / ".secrets/sentinel.sqlite3"))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    init_db(db_path)
    raw_cookie = os.getenv("SENTINEL_SECURE_COOKIE", "0")
    if raw_cookie not in {"0", "1"}:
        raise ValueError("SENTINEL_SECURE_COOKIE must be 0 or 1.")
    read_token, ingest_token = (os.getenv(name) for name in ("SENTINEL_READ_TOKEN", "SENTINEL_INGEST_TOKEN"))
    if read_token and read_token == ingest_token:
        raise ValueError("Read and ingest tokens must be distinct.")
    secure_cookie = raw_cookie == "1"
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    try:
        predict, categories = classifier if classifier is not None else load_classifier()
    except (Exception, SystemExit):
        app.logger.error("Classifier initialization failed")
        predict, categories = None, {}

    def current_user():
        cookie = request.cookies.get(COOKIE)
        if not cookie:
            return None
        with database(db_path) as connection:
            return connection.execute(
                """SELECT a.username, a.role FROM sessions s JOIN accounts a USING(username)
                WHERE s.digest=? AND s.expires>?""",
                (digest(cookie), int(time.time())),
            ).fetchone()

    def permission(scope, browser_only=False):
        def decorator(view):
            @wraps(view)
            def authorized(*args, **kwargs):
                authorization = request.headers.get("Authorization")
                if authorization is not None:
                    token = authorization.removeprefix("Bearer ")
                    tokens = {
                        name: os.getenv(f"SENTINEL_{name.upper()}_TOKEN")
                        for name in ("read", "ingest")
                    }
                    configured = tokens.get(scope)
                    if (
                        browser_only or not authorization.startswith("Bearer ")
                        or not configured or tokens["read"] == tokens["ingest"]
                        or not secrets.compare_digest(digest(token), digest(configured))
                    ):
                        abort(401, "Invalid token for this operation.")
                    g.actor = f"token:{scope}"
                else:
                    user = current_user()
                    if user is None:
                        abort(401, "Sign in to continue.")
                    if scope != "read" and user["role"] != "analyst":
                        abort(403, "Analyst access required.")
                    g.actor = user["username"]
                return view(*args, **kwargs)
            return authorized
        return decorator

    def payload(keys):
        if not request.is_json:
            abort(415, "Send application/json.")
        data = request.get_json()
        if not isinstance(data, dict) or set(data) != set(keys):
            abort(400, "Unexpected request fields.")
        return data

    @app.before_request
    def protected_write():
        if request.method != "POST":
            return
        origin = request.headers.get("Origin")
        expected = urlsplit(request.host_url)
        if (
            origin and origin != f"{expected.scheme}://{expected.netloc}"
            or request.headers.get("Sec-Fetch-Site") == "cross-site"
        ):
            abort(403, "Cross-origin writes are blocked.")
        if request.content_length and request.content_length > app.config["MAX_CONTENT_LENGTH"]:
            abort(413, "Request body is too large.")

    @app.after_request
    def protect_response(response):
        if request.path.startswith("/soc/api/"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    @app.errorhandler(sqlite3.Error)
    def database_error(error):
        app.logger.error("Database operation failed (%s)", type(error).__name__)
        return jsonify(error="Event storage is temporarily unavailable."), 503

    @app.get("/")
    @app.get("/soc")
    def dashboard():
        return render_template("soc.html")

    @app.get("/health")
    def health():
        return jsonify(status="alive")

    @app.get("/ready")
    def ready():
        with database(db_path) as connection:
            connection.execute("SELECT id FROM events LIMIT 1").fetchone()
        if predict is None:
            return jsonify(status="degraded", classifier="unavailable"), 503
        return jsonify(status="ready", classifier="available", production_alerting="pending_validation")

    @app.post("/soc/api/login")
    def login():
        data = payload(("username", "password"))
        username, password = data["username"], data["password"]
        if not isinstance(username, str) or not isinstance(password, str):
            abort(400, "Username and password must be strings.")
        if len(username) > 64 or len(password) > 128:
            abort(401, "Invalid username or password.")
        now = int(time.time())
        client = request.remote_addr or "unknown"
        with database(db_path) as connection:
            connection.execute("DELETE FROM login_attempts WHERE attempted<=?", (now - THROTTLE_WINDOW,))
            attempts = connection.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE client=?", (client,)
            ).fetchone()[0]
            if attempts >= 10:
                abort(429, "Too many sign-in attempts. Try again in five minutes.")
            connection.execute("INSERT INTO login_attempts VALUES (?, ?)", (client, now))
            account = connection.execute(
                "SELECT * FROM accounts WHERE username=?", (username,)
            ).fetchone()
        if not check_password_hash(account["password_hash"] if account else DUMMY_HASH, password) or account is None:
            abort(401, "Invalid username or password.")
        token = secrets.token_urlsafe(32)
        with database(db_path) as connection:
            previous = request.cookies.get(COOKIE, "")
            connection.execute("DELETE FROM sessions WHERE expires<=? OR digest=?", (now, digest(previous)))
            result = connection.execute(
                """INSERT INTO sessions SELECT ?, username, ? FROM accounts
                WHERE username=? AND password_hash=?""",
                (digest(token), now + SESSION_TTL, username, account["password_hash"]),
            )
            if result.rowcount != 1:
                abort(401, "Invalid username or password.")
        response = jsonify(username=username, role=account["role"])
        response.set_cookie(COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="Strict", secure=secure_cookie)
        return response

    @app.post("/soc/api/logout")
    def logout():
        with database(db_path) as connection:
            connection.execute("DELETE FROM sessions WHERE digest=?", (digest(request.cookies.get(COOKIE, "")),))
        response = jsonify(status="signed_out")
        response.delete_cookie(COOKIE, httponly=True, samesite="Strict", secure=secure_cookie)
        return response

    @app.get("/soc/api/session")
    def session():
        user = current_user()
        if user is None:
            abort(401, "Sign in to continue.")
        return jsonify(dict(user))

    @app.get("/soc/api/events")
    @permission("read")
    def list_events():
        try:
            limit = int(request.args.get("limit", 20))
            offset = int(request.args.get("offset", 0))
        except ValueError:
            abort(400, "Invalid pagination.")
        label = request.args.get("label", "")
        if not 1 <= limit <= 100 or not 0 <= offset <= 1000000 or label and label not in LABELS:
            abort(400, "Invalid event filter or pagination.")
        where, params = (" WHERE label=?", (label,)) if label else ("", ())
        with database(db_path) as connection:
            connection.execute("BEGIN")
            total = connection.execute("SELECT COUNT(*) FROM events" + where, params).fetchone()[0]
            rows = connection.execute(
                "SELECT id, label, confidence, created_at FROM events" + where
                + " ORDER BY id DESC LIMIT ? OFFSET ?", (*params, limit, offset),
            ).fetchall()
        return jsonify(events=[dict(row) for row in rows], total=total)

    def lookup_submission(connection, key, raw):
        existing = connection.execute(
            """SELECT id, features, label, confidence FROM events
            WHERE submitted_by=? AND idempotency_key=?""", (g.actor, key),
        ).fetchone()
        if existing is None:
            return None
        if existing["features"] != raw:
            abort(409, "Idempotency key was already used with different features.")
        return jsonify(id=existing["id"], label=existing["label"], confidence=existing["confidence"])

    @app.post("/soc/api/events")
    @permission("ingest")
    def ingest():
        features = payload(("features",))["features"]
        if not isinstance(features, dict) or features.keys() != set(FEATURES):
            abort(400, "Provide exactly the 41 named telemetry features.")
        key = request.headers.get("Idempotency-Key")
        if key is not None and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", key):
            abort(400, "Invalid idempotency key.")
        try:
            raw = json.dumps(features, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except ValueError:
            abort(400, "Provide finite telemetry values.")
        if key is not None:
            with database(db_path) as connection:
                previous = lookup_submission(connection, key, raw)
                if previous is not None:
                    return previous
        if predict is None:
            abort(503, "Classifier is temporarily unavailable.")
        for name, value in features.items():
            if name in CATEGORICAL:
                valid = isinstance(value, str) and value in categories[name]
            else:
                rate = name.endswith("_rate")
                valid = (
                    type(value) in (int, float) and 0 <= value <= (1 if rate else 2**53 - 1)
                    and math.isfinite(value) and (rate or value == int(value))
                )
            if not valid:
                abort(400, f"Invalid value for {name}.")
        try:
            result = predict(features)
            label = result["prediction"]
            confidence = float(result["confidence"])
            version = result["model_version"]
            if label not in LABELS or not 0 <= confidence <= 1:
                raise ValueError("Invalid classifier output")
        except Exception:
            app.logger.error("Telemetry classification failed")
            abort(503, "Classification is temporarily unavailable.")
        with database(db_path) as connection:
            cursor = connection.execute(
                """INSERT INTO events(submitted_by, idempotency_key, features, label, confidence, model_version)
                VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(submitted_by, idempotency_key) DO NOTHING""",
                (g.actor, key, raw, label, confidence, version),
            )
            if cursor.rowcount:
                return jsonify(id=cursor.lastrowid, label=label, confidence=confidence), 201
            return lookup_submission(connection, key, raw)

    @app.get("/soc/api/events/<int:event_id>")
    @permission("read")
    def detail(event_id):
        if not 0 < event_id <= 2**63 - 1:
            abort(404, "Event not found.")
        with database(db_path) as connection:
            connection.execute("BEGIN")
            event = connection.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if event is None:
                abort(404, "Event not found.")
            reviews = connection.execute(
                """SELECT id, analyst, verdict, note, created_at FROM reviews
                WHERE event_id=? ORDER BY id DESC""", (event_id,),
            ).fetchall()
        result = dict(event)
        result.pop("idempotency_key")
        result["features"] = json.loads(result["features"])
        result["reviews"] = [dict(row) for row in reviews]
        return jsonify(result)

    @app.post("/soc/api/events/<int:event_id>/reviews")
    @permission("review", browser_only=True)
    def review(event_id):
        if not 0 < event_id <= 2**63 - 1:
            abort(404, "Event not found.")
        data = payload(("verdict", "note"))
        verdict, note = data["verdict"], data["note"]
        if not isinstance(verdict, str) or verdict not in VERDICTS or not isinstance(note, str) or len(note) > 2000:
            abort(400, "Choose a review verdict and use a note of up to 2000 characters.")
        with database(db_path) as connection:
            cursor = connection.execute(
                """INSERT INTO reviews(event_id, analyst, verdict, note)
                SELECT id, ?, ?, ? FROM events WHERE id=?""", (g.actor, verdict, note.strip(), event_id),
            )
            if not cursor.rowcount:
                abort(404, "Event not found.")
            return jsonify(id=cursor.lastrowid, analyst=g.actor, verdict=verdict, note=note.strip()), 201

    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=os.getenv("SENTINEL_DB_PATH", ROOT / ".secrets/sentinel.sqlite3"), type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=5001)
    account = commands.add_parser("account")
    account.add_argument("username")
    account.add_argument("role", choices=["analyst", "viewer"])
    args = parser.parse_args()
    if args.command == "account":
        password = getpass("Password: ")
        if password != getpass("Confirm password: "):
            parser.error("Passwords do not match.")
        args.db.parent.mkdir(parents=True, exist_ok=True)
        init_db(args.db)
        try:
            set_account(args.db, args.username, password, args.role)
        except ValueError as error:
            parser.error(str(error))
    else:
        create_app(args.db).run(host="127.0.0.1", port=args.port, debug=False)


if __name__ == "__main__":
    main()