"""Human-review advisories derived from related rare model observations."""
from flask import abort, jsonify, request

from soc import VERDICTS, database

SCHEMA = """
CREATE TABLE IF NOT EXISTS rare_advisories (
    id INTEGER PRIMARY KEY,
    mode TEXT NOT NULL,
    source TEXT NOT NULL,
    entity TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    UNIQUE(mode, source, entity, bucket)
);
CREATE TABLE IF NOT EXISTS rare_advisory_reviews (
    id INTEGER PRIMARY KEY,
    advisory_id INTEGER NOT NULL REFERENCES rare_advisories(id),
    analyst TEXT NOT NULL REFERENCES accounts(username),
    verdict TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS rare_advisory_review_order ON rare_advisory_reviews(advisory_id, id DESC);
"""
RARE = {"R2L", "U2R"}
SELECT = """
SELECT a.*, COALESCE((SELECT verdict FROM rare_advisory_reviews
WHERE advisory_id=a.id ORDER BY id DESC LIMIT 1), 'unreviewed') AS review_status
FROM rare_advisories AS a
"""
GROUP = "mode=? AND source=? AND entity=? AND bucket=? AND type='network'"


def observe(connection, record, mode, prediction):
    if not prediction or prediction.get("prediction") not in RARE:
        return
    connection.execute(
        """INSERT INTO rare_advisories(mode,source,entity,bucket,observed_at) VALUES(?,?,?,?,?)
        ON CONFLICT(mode,source,entity,bucket) DO UPDATE SET observed_at=MAX(observed_at,excluded.observed_at)""",
        (mode, record["source"], record["entity"], record["bucket"], record["observed_at"]),
    )


def evidence(connection, row):
    keys = tuple(row[name] for name in ("mode", "source", "entity", "bucket"))
    items = connection.execute(
        """SELECT id,event_id,observed_at,source,json_extract(classification,'$.prediction') AS family,
        json_extract(classification,'$.confidence') AS confidence,json_extract(classification,'$.model_version') AS model_version
        FROM telemetry_observations WHERE """ + GROUP
        + """ AND json_extract(classification,'$.prediction') IS NOT NULL
        ORDER BY (family IN ('R2L','U2R')) DESC, observed_at,id LIMIT 100""", keys,
    )
    reports = connection.execute(
        """SELECT json_extract(classification,'$.prediction') AS family,
        MAX(json_extract(classification,'$.confidence')) AS maximum, COUNT(*) AS observations
        FROM telemetry_observations WHERE """ + GROUP + " AND family IS NOT NULL GROUP BY family", keys,
    ).fetchall()
    labels = {item["family"]: item for item in reports}
    rare = sorted(RARE.intersection(labels), key=lambda label: (-labels[label]["maximum"], label))
    return {
        **dict(row), "family": rare[0], "rare_families": rare,
        "maximum_model_score": labels[rare[0]]["maximum"],
        "mixed_classifications": len(labels) > 1,
        "weak_model_evidence": labels[rare[0]]["maximum"] < .75,
        "validation": "limited", "review_required": True,
        "evidence_total": sum(item["observations"] for item in reports),
        "evidence": [dict(item) for item in items],
    }


def register(app, db_path, authenticate_read, pagination):
    @app.get("/soc/api/advisories")
    def list_advisories():
        authenticate_read()
        limit, offset = pagination()
        with database(db_path) as connection:
            connection.execute("BEGIN")
            total = connection.execute("SELECT COUNT(*) FROM rare_advisories").fetchone()[0]
            rows = connection.execute(SELECT + " ORDER BY a.observed_at DESC,a.id DESC LIMIT ? OFFSET ?",
                                      (limit, offset)).fetchall()
            summaries = []
            for row in rows:
                detail = evidence(connection, row)
                detail.pop("evidence")
                summaries.append(detail)
        return jsonify(advisories=summaries, total=total)

    @app.get("/soc/api/advisories/<int:advisory_id>")
    def get_advisory(advisory_id):
        authenticate_read()
        if not 0 < advisory_id <= 2**63 - 1:
            abort(404, "Advisory not found.")
        with database(db_path) as connection:
            connection.execute("BEGIN")
            row = connection.execute(SELECT + " WHERE a.id=?", (advisory_id,)).fetchone()
            if row is None:
                abort(404, "Advisory not found.")
            detail = evidence(connection, row)
            reviews = connection.execute(
                """SELECT analyst,verdict,note,created_at FROM rare_advisory_reviews
                WHERE advisory_id=? ORDER BY id DESC LIMIT 100""", (advisory_id,),
            ).fetchall()
        return jsonify(**detail, reviews=[dict(review) for review in reviews])

    @app.post("/soc/api/advisories/<int:advisory_id>/reviews")
    def review_advisory(advisory_id):
        if "Authorization" in request.headers:
            abort(401, "Use an analyst browser session.")
        account = authenticate_read()
        if account["role"] != "analyst":
            abort(403, "Analyst access required.")
        if not 0 < advisory_id <= 2**63 - 1:
            abort(404, "Advisory not found.")
        if not request.is_json:
            abort(415, "Send application/json.")
        body = request.get_json()
        if (not isinstance(body, dict) or set(body) != {"verdict", "note"}
            or not isinstance(body["verdict"], str) or body["verdict"] not in VERDICTS
            or not isinstance(body["note"], str) or len(body["note"]) > 2000):
            abort(400, "Choose a verdict and a note of up to 2000 characters.")
        with database(db_path) as connection:
            entry = connection.execute(
                """INSERT INTO rare_advisory_reviews(advisory_id,analyst,verdict,note)
                SELECT id,?,?,? FROM rare_advisories WHERE id=?""",
                (account["username"], body["verdict"], body["note"], advisory_id),
            )
            if not entry.rowcount:
                abort(404, "Advisory not found.")
        return jsonify(analyst=account["username"], verdict=body["verdict"]), 201