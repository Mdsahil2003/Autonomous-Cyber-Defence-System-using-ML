"""Compose Sentinel SOC with versioned source telemetry and incident review."""
import argparse
import hmac
import json
import logging
import os
from pathlib import Path
import time

from flask import abort, jsonify, render_template, request

from soc import FEATURES, LABELS, ROOT, VERDICTS, create_app as base_app, database, digest, init_db, load_classifier
from telemetry_rules import RULES, SCHEMAS
from soc_advisories import SCHEMA as ADVISORY_SCHEMA, register as register_advisories
from telemetry_store import Conflict, DetectionFailure, SCHEMA, SOURCE, ingest, incident_evidence, normalize, observation, utc

diagnostics = logging.getLogger("sentinel.telemetry")
diagnostics.setLevel(logging.INFO)
if not diagnostics.handlers:
    diagnostics.addHandler(logging.StreamHandler())
diagnostics.propagate = False
SOURCE_STALE = 900
RULE_NAMES = {rule.name for rule in RULES}
MAX_SQL_ID = 2**63 - 1
INCIDENT_SELECT = """
SELECT i.*, COALESCE((
    SELECT verdict FROM telemetry_reviews AS r WHERE r.incident_id=i.id ORDER BY r.id DESC LIMIT 1
), 'unreviewed') AS review_status FROM telemetry_incidents AS i
"""


def source_config():
    try:
        sources = json.loads(os.getenv("SENTINEL_SOURCES_JSON", "{}"))
        if not isinstance(sources, dict) or len(sources) > 100:
            raise ValueError
        tokens = {token for scope in ("READ", "INGEST") if (token := os.getenv(f"SENTINEL_{scope}_TOKEN"))}
        for name, config in sources.items():
            if (
                not SOURCE.fullmatch(name) or not isinstance(config, dict) or set(config) != {"type", "token"}
                or not isinstance(config["type"], str) or config["type"] not in SCHEMAS
                or not isinstance(config["token"], str) or not 16 <= len(config["token"]) <= 256
                or config["token"] in tokens
            ):
                raise ValueError
            tokens.add(config["token"])
        return {name: (config["type"], digest(config["token"])) for name, config in sources.items()}
    except ValueError:
        raise ValueError("Invalid SENTINEL_SOURCES_JSON configuration.") from None


def load_runtime_classifier():
    try:
        return load_classifier()
    except (Exception, SystemExit):
        logging.getLogger(__name__).error("Network classifier unavailable")
        categories = json.loads((ROOT / "data/feature_mappings.json").read_text(encoding="utf-8"))
        return None, {name: set(items) for name, items in categories.items()}


def safe_predict(predict):
    def classify(features):
        if predict is None:
            return None
        try:
            result = predict(features)
            label, confidence, model_version = result["prediction"], float(result["confidence"]), result["model_version"]
            if label not in LABELS or not 0 <= confidence <= 1 or not isinstance(model_version, str):
                raise ValueError
            return {"prediction": label, "confidence": confidence, "model_version": model_version}
        except Exception:
            logging.getLogger(__name__).error("Network classification unavailable for one event")
            return None
    return classify


def setup(path):
    with database(path) as connection:
        connection.executescript(SCHEMA + ADVISORY_SCHEMA)


def pagination():
    try:
        limit, offset = int(request.args.get("limit", 25)), int(request.args.get("offset", 0))
    except ValueError:
        abort(400, "Invalid pagination.")
    if not 1 <= limit <= 100 or not 0 <= offset <= 1000000:
        abort(400, "Invalid pagination.")
    return limit, offset


def bearer():
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer ") or len(authorization) > 263:
        return ""
    return authorization[7:]


def create_app(db_path=None, classifier=None):
    db_path = Path(db_path or os.getenv("SENTINEL_DB_PATH", ROOT / ".secrets/sentinel.sqlite3"))
    sources = source_config()
    classifier = classifier if classifier is not None else load_runtime_classifier()
    predict, categories = classifier
    classify = safe_predict(predict)
    app = base_app(db_path, classifier)
    app.config["SOURCE_TELEMETRY_ENABLED"] = True
    setup(db_path)

    def authenticate_read():
        if "Authorization" not in request.headers:
            return app.view_functions["session"]().get_json()
        token = os.getenv("SENTINEL_READ_TOKEN")
        if not token or token == os.getenv("SENTINEL_INGEST_TOKEN") or not hmac.compare_digest(digest(token), digest(bearer())):
            abort(401, "Read authorization required.")
        return None

    @app.after_request
    def telemetry_diagnostics(response):
        if request.path == "/soc/api/telemetry" and request.method == "POST":
            code = response.status_code
            outcome = {201: "accepted", 200: "duplicate_suppressed"}.get(
                code, "ingest_failed" if code >= 500 else "rejected"
            )
            diagnostics.info(json.dumps({"event": outcome, "status": code}))
        return response

    @app.errorhandler(DetectionFailure)
    def failed_detection(_error):
        diagnostics.error(json.dumps({"event": "detection_failed", "status": 503}))
        return jsonify(error="Telemetry correlation is temporarily unavailable."), 503

    @app.get("/soc/coverage")
    def coverage_page():
        return render_template("coverage.html")

    @app.post("/soc/api/telemetry")
    def ingest_telemetry():
        token = bearer()
        if not token:
            abort(401, "Source authorization required.")
        token_hash = digest(token)
        source = next((name for name, (_, expected) in sources.items() if hmac.compare_digest(expected, token_hash)), None)
        if source is None:
            abort(401, "Source authorization required.")
        if not request.is_json:
            abort(415, "Send application/json.")
        raw = request.get_json()
        try:
            event = normalize(raw, FEATURES, categories)
            if event["source"] != source or event["type"] != sources[source][0]:
                abort(403, "Token does not authorize this telemetry source and type.")
            with database(db_path) as connection:
                result = ingest(connection, event, "source:" + source, "live", classify, int(time.time()))
        except Conflict as error:
            abort(409, str(error))
        except ValueError as error:
            abort(400, str(error))
        return jsonify(result), 200 if result["duplicate"] else 201

    @app.get("/soc/api/telemetry")
    def list_telemetry():
        authenticate_read()
        limit, offset = pagination()
        with database(db_path) as connection:
            connection.execute("BEGIN")
            total = connection.execute("SELECT COUNT(*) FROM telemetry_observations").fetchone()[0]
            events = connection.execute(
                """SELECT id,source,event_id,type,mode,actor,observed_at,fields,classification
                FROM telemetry_observations ORDER BY observed_at DESC,id DESC LIMIT ? OFFSET ?""", (limit, offset),
            ).fetchall()
        return jsonify(events=[observation(row) for row in events], total=total)

    @app.get("/soc/api/coverage")
    def coverage():
        authenticate_read()
        now = int(time.time())
        with database(db_path) as connection:
            connection.execute("BEGIN")
            observed = {
                (row["source"], row["type"]): row for row in connection.execute(
                    """SELECT source,type,MAX(received_at) AS last_seen FROM telemetry_observations
                    WHERE mode='live' GROUP BY source,type"""
                )
            }
            fixture_sources = list(connection.execute(
                """SELECT source,type,MAX(received_at) AS last_seen FROM telemetry_observations
                WHERE mode='fixture' GROUP BY source,type ORDER BY source,type"""
            ))
            verified = {row[0] for row in connection.execute("SELECT DISTINCT rule FROM telemetry_incidents WHERE mode='fixture'")}
        summary = []
        for name, (kind, _) in sorted(sources.items()):
            latest = observed[(name, kind)]["last_seen"] if (name, kind) in observed else None
            status = "awaiting" if latest is None else ("stale" if now - latest >= SOURCE_STALE else "connected")
            summary.append({"source": name, "type": kind, "connection_status": status,
                            "last_seen": utc(latest) if latest is not None else None})
        for row in fixture_sources:
            summary.append({"source": row["source"], "type": row["type"], "connection_status": "fixture_only",
                            "last_seen": utc(row["last_seen"])})
        dependencies = {}
        for kind in SCHEMAS:
            live = [item for item in summary if item["type"] == kind and item["connection_status"] != "fixture_only"]
            missing = [item["source"] for item in live if item["connection_status"] != "connected"]
            if not live:
                status = "unconfigured"
            elif not missing:
                status = "ready"
            elif len(missing) == len(live):
                status = "unavailable"
            else:
                status = "partial"
            dependencies[kind] = {"status": status, "missing_sources": missing}
            stale_count = sum(item["connection_status"] == "stale" for item in live)
            if stale_count:
                diagnostics.warning(json.dumps({"event": "stale_sources", "type": kind, "count": stale_count}))
        return jsonify(sources=summary, families=[{
            "rule": rule.name, "family": rule.family, "source": rule.source,
            "required_fields": list(SCHEMAS[rule.source][1]), "fixture_verified": rule.name in verified,
            "representative_verified": False, "blind_spot": rule.blind_spot,
            "live_dependency": dependencies[rule.source],
        } for rule in RULES])

    @app.get("/soc/api/incidents")
    def incidents():
        authenticate_read()
        limit, offset = pagination()
        rule, mode = request.args.get("rule", ""), request.args.get("mode", "")
        if (rule and rule not in RULE_NAMES) or mode not in {"", "live", "fixture"}:
            abort(400, "Unknown incident filter.")
        args = (rule, rule, mode, mode)
        where = " WHERE (?='' OR i.rule=?) AND (?='' OR i.mode=?)"
        with database(db_path) as connection:
            connection.execute("BEGIN")
            total = connection.execute("SELECT COUNT(*) FROM telemetry_incidents AS i" + where, args).fetchone()[0]
            found = connection.execute(INCIDENT_SELECT + where + " ORDER BY i.observed_at DESC,i.id DESC LIMIT ? OFFSET ?",
                                       (*args, limit, offset)).fetchall()
        return jsonify(incidents=[dict(row) for row in found], total=total)

    @app.get("/soc/api/incidents/<int:incident_id>")
    def incident(incident_id):
        authenticate_read()
        if not 0 < incident_id <= MAX_SQL_ID:
            abort(404, "Incident not found.")
        with database(db_path) as connection:
            connection.execute("BEGIN")
            found = connection.execute(INCIDENT_SELECT + " WHERE i.id=?", (incident_id,)).fetchone()
            if not found:
                abort(404, "Incident not found.")
            evidence = incident_evidence(connection, found)
            reviews = connection.execute(
                """SELECT analyst,verdict,note,created_at FROM telemetry_reviews WHERE incident_id=?
                ORDER BY id DESC LIMIT 100""", (incident_id,),
            ).fetchall()
        return jsonify(**dict(found), evidence=evidence, reviews=[dict(row) for row in reviews])

    @app.post("/soc/api/incidents/<int:incident_id>/reviews")
    def review_incident(incident_id):
        if "Authorization" in request.headers:
            abort(401, "Use an analyst browser session.")
        account = authenticate_read()
        if account["role"] != "analyst":
            abort(403, "Analyst access required.")
        if not 0 < incident_id <= MAX_SQL_ID:
            abort(404, "Incident not found.")
        if not request.is_json:
            abort(415, "Send application/json.")
        body = request.get_json()
        if (
            not isinstance(body, dict) or set(body) != {"verdict", "note"}
            or not isinstance(body["verdict"], str) or body["verdict"] not in VERDICTS
            or not isinstance(body["note"], str) or len(body["note"]) > 2000
        ):
            abort(400, "Choose a verdict and a note of up to 2000 characters.")
        with database(db_path) as connection:
            cursor = connection.execute(
                """INSERT INTO telemetry_reviews(incident_id,analyst,verdict,note)
                SELECT id,?,?,? FROM telemetry_incidents WHERE id=?""",
                (account["username"], body["verdict"], body["note"], incident_id),
            )
            if not cursor.rowcount:
                abort(404, "Incident not found.")
        return jsonify(analyst=account["username"], verdict=body["verdict"]), 201

    register_advisories(app, db_path, authenticate_read, pagination)
    return app


def replay(db_path, path):
    predict, categories = load_runtime_classifier()
    classify = safe_predict(predict)
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Replay files must be at most 16 MiB.")
    records = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            if len(line) > 16 * 1024:
                raise ValueError(f"Replay line {line_number} is too long.")
            try:
                records.append(normalize(json.loads(line), FEATURES, categories))
            except ValueError as error:
                raise ValueError(f"Invalid replay line {line_number}: {error}") from None
    db_path.parent.mkdir(parents=True, exist_ok=True)
    init_db(db_path)
    setup(db_path)
    duplicates = 0
    now = int(time.time())
    with database(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        for event in records:
            result = ingest(connection, event, "offline-replay", "fixture", classify, now)
            duplicates += int(result["duplicate"])
    return {"accepted": len(records) - duplicates, "duplicates": duplicates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=os.getenv("SENTINEL_DB_PATH", ROOT / ".secrets/sentinel.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve").add_argument("--port", type=int, default=5001)
    commands.add_parser("replay").add_argument("file", type=Path)
    args = parser.parse_args()
    if args.command == "serve":
        create_app(args.db).run(host="127.0.0.1", port=args.port, debug=False)
    else:
        try:
            print(json.dumps(replay(args.db, args.file)))
        except DetectionFailure:
            parser.error("Replay rolled back because telemetry correlation failed.")
        except (ValueError, OSError) as error:
            parser.error(str(error))


if __name__ == "__main__":
    main()