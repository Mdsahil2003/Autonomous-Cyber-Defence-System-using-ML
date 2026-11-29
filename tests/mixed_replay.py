"""Replay a labeled, synthetic mixed SOC workload through real localhost HTTP."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from release_recovery import ROOT, SERVER, service
from soc import init_db, set_account

# Each row describes observable strong and benign-lookalike inputs, independent of the rule engine.
CASES = {
    "dos": ("network", {"packets": 5000, "destination_ports": [443]}, {"packets": 4999}, 2),
    "recon": ("network", {"packets": 30, "destination_ports": []}, {}, 2),
    "repeated_failures": ("auth", {"outcome": "failure", "risk": "normal"}, {"outcome": "success"}, 5),
    "suspicious_signin": ("auth", {"outcome": "success", "risk": "elevated"}, {"risk": "normal"}, 1),
    "suspicious_web": ("web", {"action": "blocked", "signal": "flagged"}, {"signal": "none"}, 1),
    "malware": ("endpoint", {"signal": "malware", "severity": "high"}, {"severity": "medium"}, 1),
    "ransomware": ("endpoint", {"signal": "ransomware", "severity": "high"}, {"severity": "medium"}, 1),
    "endpoint_privilege": ("endpoint", {"signal": "privilege_change", "severity": "high"}, {"severity": "medium"}, 1),
    "lateral_movement": ("endpoint", {"signal": "lateral_movement", "severity": "high"}, {"severity": "medium"}, 1),
    "phishing": ("email", {"signal": "phishing", "confidence": "high"}, {"confidence": "medium"}, 1),
    "unusual_egress": ("egress", {"bytes": 536870912, "approved": False}, {"bytes": 536870911}, 2),
    "cloud_identity": ("cloud", {"action": "identity_use", "risk": "elevated"}, {"risk": "normal"}, 1),
    "cloud_privilege": ("cloud", {"action": "privilege_change", "risk": "elevated"}, {"risk": "normal"}, 1),
}
ENTITY = {"network": "peer", "auth": "account", "web": "client", "endpoint": "host",
          "email": "mailbox", "egress": "peer", "cloud": "principal"}
FALSE_LOOKALIKES = {"dos", "repeated_failures", "suspicious_web"}
SPLIT = {"dos", "recon", "repeated_failures", "unusual_egress"}

MEMORY = """
def peak_rss():
    if sys.platform == 'win32':
        from ctypes import Structure, byref, c_size_t, c_ulong, sizeof, windll
        class Counters(Structure):
            _fields_ = [('cb', c_ulong), ('faults', c_ulong), ('peak', c_size_t),
                        ('remaining', c_size_t * 7)]
        values = Counters()
        values.cb = sizeof(values)
        kernel = windll.kernel32
        kernel.GetCurrentProcess.restype = c_size_t
        psapi = windll.psapi.GetProcessMemoryInfo
        psapi.argtypes = [c_size_t, type(byref(values)).__mro__[0], c_ulong] if False else [c_size_t, __import__('ctypes').c_void_p, c_ulong]
        if not psapi(kernel.GetCurrentProcess(), byref(values), values.cb):
            raise OSError('Process memory counters unavailable')
        return values.peak
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == 'darwin' else 1024)
print('PEAK_RSS_BYTES', peak_rss(), flush=True)
""".replace("type(byref(values)).__mro__[0], c_ulong] if False else [c_size_t, __import__('ctypes').c_void_p, c_ulong]", "c_void_p, c_ulong]").replace(
    "c_ulong, sizeof", "c_ulong, c_void_p, sizeof"
)
MIXED_SERVER = (
    SERVER.replace("from soc import create_app", "from soc_runtime import create_app\nimport logging\n"
                   'logging.basicConfig(level=logging.INFO, format="%(message)s")') + MEMORY
)
API = "/soc/api"
BASE = datetime(2026, 11, 10, 13, 0, tzinfo=timezone.utc)


def batch(index):
    cases = []
    for rule_index, (rule, (kind, strong, weak, count)) in enumerate(CASES.items()):
        for label_index, label in enumerate(("positive_a", "positive_b", "benign", "miss", "lookalike")):
            if label == "lookalike" and rule not in FALSE_LOOKALIKES:
                continue
            identity = f"sample-{rule}-{label_index}"
            if kind in {"network", "egress", "web"}:
                identity = f"192.0.2.{1 + rule_index * 5 + label_index}"
            key = f"b{index}-{rule}-{label}"
            rows = []
            for step in range(count):
                fields = {**strong, ENTITY[kind]: identity}
                if label in {"benign", "miss"} and (label != "miss" or rule not in SPLIT):
                    fields.update(weak)
                if rule == "recon":
                    port_count = 9 if label == "benign" else 10
                    fields["destination_ports"] = list(range(100 + step * 10, 100 + step * 10 + port_count))
                observed = BASE + timedelta(minutes=index * 10, seconds=10 + step * 7)
                if label == "miss" and rule in SPLIT and step == count - 1:
                    observed += timedelta(minutes=5)
                if step % 2:
                    observed = observed.astimezone(timezone(timedelta(hours=5, minutes=30)))
                rows.append({"schema_version": 1, "source": f"sim-{kind}", "type": kind, "event_id": f"{key}-{step}",
                             "observed_at": observed.isoformat(), "fields": fields})
            cases.append((rule, label, identity, list(reversed(rows))))
    return cases


def p95(values):
    return round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 3) if values else None


def sql_snapshot(path):
    with closing(sqlite3.connect(path)) as db:
        integrity = db.execute("PRAGMA quick_check").fetchone()[0]
        assert integrity == "ok"
        return (
            db.execute("SELECT id,source,event_id,type,observed_at,fields FROM telemetry_observations ORDER BY id").fetchall(),
            db.execute("SELECT id,rule,source,entity,bucket,evidence_count,reason FROM telemetry_incidents ORDER BY id").fetchall(),
            db.execute("SELECT * FROM telemetry_reviews ORDER BY id").fetchall(),
        )


def run(directory, rounds, interval):
    active, restored = directory / "live.sqlite3", directory / "restored.sqlite3"
    username, password, read, legacy = (secrets.token_urlsafe(24) for _ in range(4))
    source_config = {f"sim-{kind}": {"type": kind, "token": secrets.token_urlsafe(24)} for kind in ENTITY}
    init_db(active)
    set_account(active, username, password, "analyst")
    initial_size = active.stat().st_size
    latency, per_family = [], defaultdict(list)
    expected = {}
    counts = Counter()
    request_time = 0.0
    during_replay = 0.0
    logs = []
    paused_at = None

    def serve(path, name):
        logs.append(directory / name)
        return service(path, directory, read, legacy, server=MIXED_SERVER, logfile_name=name,
                       extra_env={"SENTINEL_SOURCES_JSON": json.dumps(source_config)})

    def submit(call, record, expected_code, authorized=True):
        token = source_config[record["source"]]["token"] if authorized else "invalid"
        start = monotonic()
        code, result = call(API + "/telemetry", record, token)
        elapsed = (monotonic() - start) * 1000
        assert code == expected_code, (record["type"], record["event_id"], code, result)
        counts[code] += 1
        if code == 201:
            latency.append(elapsed)
        return elapsed

    def submit_batch(call, index):
        nonlocal during_replay, request_time
        start = monotonic()
        cases = batch(index)
        # Interleave unrelated identities and source types before completing each case.
        for position in range(max(len(case[3]) for case in cases)):
            for rule, label, entity, rows in cases:
                if position >= len(rows):
                    continue
                record = rows[position]
                elapsed = submit(call, record, 201)
                request_time += elapsed / 1000
                if position == len(rows) - 1:
                    if label.startswith("positive"):
                        per_family[rule].append(elapsed)
                    key = (rule, record["source"], entity, int((BASE + timedelta(minutes=index * 10)).timestamp()) // 300)
                    expected[key] = (label, {row["event_id"] for row in rows})
                    submit(call, record, 200)
                    if index == 0 and label == "positive_a":
                        incomplete = {**record, "event_id": record["event_id"] + "-bad", "fields": {}}
                        submit(call, incomplete, 400)
                        submit(call, record, 401, authorized=False)
                sleep(interval)
        during_replay += monotonic() - start

    half = rounds // 2
    with serve(active, "before.log") as call:
        assert call("/ready")[0] == 200
        for index in range(half):
            submit_batch(call, index)
        status, body = call(API + "/incidents?rule=dos", token=read)
        assert status == 200
        incident_id = body["incidents"][0]["id"]
        assert call(API + "/login", {"username": username, "password": password})[0] == 200
        assert call(f"{API}/incidents/{incident_id}/reviews", {"verdict": "confirmed", "note": "restore-drill"}, None)[0] == 201
        with closing(sqlite3.connect(active)) as source, closing(sqlite3.connect(restored)) as target:
            source.backup(target)
        paused_at = sql_snapshot(restored)
    with serve(active, "after.log") as call:
        assert sql_snapshot(active) == paused_at
        assert call("/ready")[0] == 200
        # Move recorded receipt times in a disposable DB to simulate a prolonged source outage.
        with closing(sqlite3.connect(active)) as db, db:
            db.execute("UPDATE telemetry_observations SET received_at=received_at-1800 WHERE source='sim-auth'")
        coverage = call(API + "/coverage", token=read)[1]
        assert next(item for item in coverage["sources"] if item["source"] == "sim-auth")["connection_status"] == "stale"
        assert next(item for item in coverage["families"] if item["rule"] == "repeated_failures")["live_dependency"]["status"] == "unavailable"
        for index in range(half, rounds):
            submit_batch(call, index)
        coverage = call(API + "/coverage", token=read)[1]
        assert next(item for item in coverage["families"] if item["rule"] == "repeated_failures")["live_dependency"]["status"] == "ready"
        assert call(f"{API}/incidents/{incident_id}", token=read)[1]["reviews"][0]["analyst"] == username
        for rule in CASES:
            offset = 0
            while True:
                status, page = call(f"{API}/incidents?rule={rule}&limit=100&offset={offset}", token=read)
                assert status == 200
                for item in page["incidents"]:
                    key = (rule, item["source"], item["entity"], item["bucket"])
                    status, details = call(f"{API}/incidents/{item['id']}", token=read)
                    assert status == 200
                    assert {row["event_id"] for row in details["evidence"]} == expected[key][1], key
                offset += len(page["incidents"])
                if offset >= page["total"]:
                    break
    final = sql_snapshot(active)
    with serve(restored, "restore.log") as call:
        assert call("/ready")[0] == 200
        assert sql_snapshot(restored) == paused_at
        assert call(f"{API}/incidents/{incident_id}", token=read)[1]["reviews"][0]["note"] == "restore-drill"

    metrics = {
        name: dict(detected=0, missed=0, benign=0, false_alerts=0, duplicate_alerts=0, grouping_errors=0,
                   trigger_commit_p95_ms=p95(per_family[name]))
        for name in CASES
    }
    incidents = defaultdict(list)
    for _, rule, source, entity, bucket, count, _ in final[1]:
        incidents[rule, source, entity, bucket].append(count)
    for key, (label, expected_ids) in expected.items():
        found = incidents.pop(key, [])
        result = metrics[key[0]]
        if label.startswith("positive") or label == "miss":
            result["detected" if found else "missed"] += 1
        else:
            result["benign"] += 1
            result["false_alerts"] += bool(found)
        result["duplicate_alerts"] += max(0, len(found) - 1)
        result["grouping_errors"] += sum(count != len(expected_ids) for count in found)
        assert bool(found) == (label.startswith("positive") or label == "lookalike"), (key, label, found)
    assert not incidents, incidents
    assert not any(item["duplicate_alerts"] or item["grouping_errors"] for item in metrics.values())
    assert len(final[0]) == counts[201] and len(final[2]) == 1
    logs_content = [path.read_text(encoding="utf-8") for path in logs]
    metrics_log = [line for log in logs_content for line in log.splitlines()]
    parsed = Counter(item["event"] for item in (json.loads(line) for line in metrics_log if line.startswith('{"event":')))
    assert parsed["accepted"] == counts[201] and parsed["duplicate_suppressed"] == counts[200]
    assert parsed["rejected"] == counts[400] + counts[401] and parsed["stale_sources"] >= 1
    for secret in [password, read, legacy, username, *(item["token"] for item in source_config.values())]:
        assert all(secret not in log for log in logs_content)
    peak = max(int(value.split()[1]) for value in metrics_log if value.startswith("PEAK_RSS_BYTES "))
    return {
        "scope": "synthetic HTTP replay", "rounds": rounds, "offered_interval_ms": interval * 1000,
        "requests_by_http_status": dict(counts), "families": metrics,
        "active_replay_seconds": round(during_replay, 3),
        "accepted_per_second_including_pacing": round(counts[201] / during_replay, 2),
        "accepted_per_second_during_new_record_requests": round(counts[201] / request_time, 2),
        "new_record_p95_ms": p95(latency), "peak_process_rss_bytes": peak,
        "sqlite_initial_bytes": initial_size, "sqlite_final_bytes": active.stat().st_size,
        "sqlite_growth_bytes": active.stat().st_size - initial_size,
        "restart_restore_verified": True, "redacted_diagnostics": dict(parsed),
        "before_restart_counts": [len(rows) for rows in paused_at],
        "final_counts": [len(rows) for rows in final],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=16)
    parser.add_argument("--interval-ms", type=float, default=30)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.rounds < 2 or args.interval_ms < 0:
        parser.error("Use at least two rounds and a nonnegative interval.")
    if args.output and args.output.exists():
        parser.error("Choose a new output path.")
    with TemporaryDirectory() as temporary:
        result = run(Path(temporary), args.rounds, args.interval_ms / 1000)
    output = json.dumps(result, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(output)
    print(output, end="")