"""Versioned observation ingestion and deterministic five-minute incident correlation."""
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import math
import re
import sqlite3

from telemetry_rules import RULES, SCHEMAS
from soc_advisories import observe

SCHEMA = """
CREATE TABLE IF NOT EXISTS telemetry_observations (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    type TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('live', 'fixture')),
    actor TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    entity TEXT NOT NULL,
    fields TEXT NOT NULL,
    classification TEXT,
    UNIQUE(mode, source, event_id)
);
CREATE INDEX IF NOT EXISTS telemetry_group ON telemetry_observations(mode, source, type, entity, bucket);
CREATE INDEX IF NOT EXISTS telemetry_health ON telemetry_observations(mode, source, received_at);
CREATE TABLE IF NOT EXISTS telemetry_incidents (
    id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    source TEXT NOT NULL,
    type TEXT NOT NULL,
    mode TEXT NOT NULL,
    entity TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    evidence_count INTEGER NOT NULL,
    reason TEXT NOT NULL,
    UNIQUE(rule, source, mode, entity, bucket)
);
CREATE TABLE IF NOT EXISTS telemetry_reviews (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES telemetry_incidents(id),
    analyst TEXT NOT NULL REFERENCES accounts(username),
    verdict TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS telemetry_incident_review ON telemetry_reviews(incident_id, id DESC);
"""
RULE_BY_NAME = {rule.name: rule for rule in RULES}
GROUP = " mode=? AND source=? AND telemetry_observations.type=? AND entity=? AND bucket=? AND "
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
SOURCE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")


class Conflict(ValueError):
    pass


class DetectionFailure(RuntimeError):
    pass


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize(record, features, categories):
    if not isinstance(record, dict) or set(record) != {"schema_version", "source", "event_id", "type", "observed_at", "fields"}:
        raise ValueError("Expected the six version 1 envelope fields.")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("Unsupported schema version.")
    for name, pattern in (("source", SOURCE), ("event_id", ID)):
        if not isinstance(record[name], str) or not pattern.fullmatch(record[name]):
            raise ValueError(f"Invalid {name}.")
    kind = record["type"]
    if not isinstance(kind, str) or kind not in SCHEMAS:
        raise ValueError("Unknown telemetry type.")
    timestamp = record["observed_at"]
    if not isinstance(timestamp, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)", timestamp):
        raise ValueError("Use an ISO 8601 timestamp with an explicit offset.")
    try:
        observed = datetime.fromisoformat(timestamp).astimezone(timezone.utc)
        if not 2000 <= observed.year <= 2100:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("Invalid observation time.") from None
    entity, validators = SCHEMAS[kind]
    fields = record["fields"]
    if (
        not isinstance(fields, dict) or set(fields) - ({"features"} if kind == "network" else set()) != set(validators)
        or any(not check(fields[name]) for name, check in validators.items())
    ):
        raise ValueError("Fields do not match the telemetry type.")
    fields = fields.copy()
    for name in ("peer", "client"):
        if name in fields:
            fields[name] = str(ip_address(fields[name]))
    if "destination_ports" in fields:
        fields["destination_ports"] = sorted(fields["destination_ports"])
    if "features" in fields:
        raw = fields["features"]
        if not isinstance(raw, dict) or set(raw) != set(features):
            raise ValueError("Provide all 41 named classifier features together.")
        for name, value in raw.items():
            if name in {"protocol_type", "service", "flag"}:
                valid = isinstance(value, str) and value in categories.get(name, ())
            else:
                rate = name.endswith("_rate")
                valid = (
                    type(value) in (int, float) and 0 <= value <= (1 if rate else 2**53 - 1)
                    and math.isfinite(value) and (rate or value == int(value))
                )
            if not valid:
                raise ValueError(f"Invalid classifier feature {name}.")
    return {
        **record, "fields": fields, "entity": fields[entity],
        "observed_at": observed.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "bucket": int(observed.timestamp()) // 300,
    }


def correlation(connection, mode, event):
    args = (mode, event["source"], event["type"], event["entity"], event["bucket"])
    for rule in RULES:
        if rule.source != event["type"]:
            continue
        where = GROUP + rule.predicate
        count, last_seen = connection.execute(
            "SELECT COUNT(*), MAX(observed_at) FROM telemetry_observations WHERE" + where, args,
        ).fetchone()
        join = ", json_each(fields, '$.destination_ports') AS port" if rule.name == "recon" else ""
        amount = connection.execute(
            "SELECT " + rule.measure + " FROM telemetry_observations" + join + " WHERE" + where, args,
        ).fetchone()[0]
        if not amount or amount < rule.minimum:
            continue
        reason = f"{amount:,} {rule.unit} in a UTC five-minute window. Threshold {rule.minimum:,}."
        connection.execute(
            """INSERT INTO telemetry_incidents(rule, mode, source, type, entity, bucket, observed_at, evidence_count, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(rule, source, mode, entity, bucket) DO UPDATE SET
            observed_at=excluded.observed_at, evidence_count=excluded.evidence_count, reason=excluded.reason""",
            (rule.name, *args, last_seen, count, reason),
        )


def ingest(connection, record, actor, mode, predict, now):
    event_fields = json.dumps(record["fields"], sort_keys=True, separators=(",", ":"))
    if not connection.in_transaction:
        connection.execute("BEGIN IMMEDIATE")
    previous = connection.execute(
        """SELECT id, type, observed_at, fields, classification FROM telemetry_observations
        WHERE mode=? AND source=? AND event_id=?""",
        (mode, record["source"], record["event_id"]),
    ).fetchone()
    if previous:
        if (previous["type"], previous["observed_at"], previous["fields"]) != (
            record["type"], record["observed_at"], event_fields
        ):
            raise Conflict("This source event ID already identifies different telemetry.")
        return {"id": previous["id"], "duplicate": True, "classification": (
            json.loads(previous["classification"]) if previous["classification"] else None
        )}
    classification = None
    raw = record["fields"].get("features")
    if raw is not None:
        result = predict(raw) if predict is not None else None
        classification = result if result is not None else {"status": "unavailable"}
    cursor = connection.execute(
        """INSERT INTO telemetry_observations(source,event_id,type,mode,actor,observed_at,received_at,bucket,entity,fields,classification)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (record["source"], record["event_id"], record["type"], mode, actor, record["observed_at"],
         now, record["bucket"], record["entity"], event_fields,
         json.dumps(classification, allow_nan=False) if classification is not None else None),
    )
    try:
        correlation(connection, mode, record)
        observe(connection, record, mode, classification)
    except sqlite3.Error:
        raise DetectionFailure from None
    return {"id": cursor.lastrowid, "duplicate": False, "classification": classification}


def observation(row):
    result = dict(row)
    result["schema_version"] = 1
    result["fields"] = json.loads(result["fields"])
    if "classification" in result and result["classification"]:
        result["classification"] = json.loads(result["classification"])
    return result


def incident_evidence(connection, incident):
    rule = RULE_BY_NAME[incident["rule"]]
    args = tuple(incident[name] for name in ("mode", "source", "type", "entity", "bucket"))
    return [
        observation(row) for row in connection.execute(
            """SELECT id,event_id,source,type,observed_at,fields FROM telemetry_observations WHERE"""
            + GROUP + rule.predicate + " ORDER BY observed_at, id LIMIT 100", args,
        )
    ]