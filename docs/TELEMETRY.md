# Sentinel SOC source telemetry

The source telemetry runtime composes the existing analyst application with additive SQLite tables. It listens on localhost by default. Continue to provision analyst/viewer accounts through src/soc.py. Both runtimes use the same database and existing dashboard API.

```powershell
$python = '.\.soc-venv\Scripts\python.exe'
$env:PYTHONUTF8 = '1'
& $python -B src/soc.py account local-analyst analyst
& $python -B src/soc_runtime.py replay data/telemetry_network_auth_web.jsonl
& $python -B src/soc_runtime.py serve
```

Open http://127.0.0.1:5001 and use Coverage and incidents. For disposable testing, set SENTINEL_DB_PATH to a new test database before provisioning the account. The Docker image starts `soc_runtime:create_app`. The existing classifier-only entry point `src/soc.py serve` can serve its original routes during rollback. Backup the database with SQLite's online backup API before deployment. Both runtimes leave the additive telemetry tables in place.

## Source ingestion contract

POST a JSON object to `/soc/api/telemetry` with a source-bound bearer token. Set `SENTINEL_SOURCES_JSON` through the runtime secret manager as a JSON map of configured source names to objects with exactly `type` and `token`. Each token must be distinct from all other source tokens and from the existing read and legacy ingest tokens. Tokens are never returned by the API. Restart the runtime after updating configuration. The new telemetry route requires a source token. A browser analyst or a read token can list observations, coverage and incidents. Incident review requires an analyst browser session. The existing request limit is 16 KiB.

| Envelope field | Meaning |
| --- | --- |
| schema_version | Integer 1 |
| source | Configured source name, 1–64 ASCII alphanumeric characters plus dot, underscore or hyphen |
| event_id | Stable upstream ID, 1–128 ASCII alphanumeric characters plus dot, underscore, hyphen or colon |
| type | Configured telemetry type |
| observed_at | ISO 8601 timestamp with explicit offset, normalized to UTC with microsecond precision |
| fields | Exact field names for the type below |

| Type | Fields |
| --- | --- |
| network | peer IP, packets as a nonnegative integer below 2^40, destination_ports as at most 128 unique integers 1–65535, optional features object containing all 41 compatible NSL-KDD inputs |
| auth | account ID, outcome success/failure, risk normal/elevated |
| web | client IP, action allowed/blocked, signal none/flagged from the upstream WAF or application |

Only an adapter with equivalent network measurements should submit the optional 41-feature object. The bundled classifier is used only for compatible records, and a classifier outage produces an unavailable classification while retaining the observation and its rule evidence. Adapt upstream WAF and identity signals into the enumerated fields. Raw sensitive payloads do not belong in any source record.

Source and actor are server-bound for live ingestion. The first accepted event returns 201. Matching canonical payload, source and ID returns 200, and reuse of the same ID for different data returns 409. Live and fixture identifiers are isolated. Replay reads local NDJSON through the same field validation and writes fixture-only rows. Syntax and field validation occur before writes. A replay file is one transaction. A conflicting ID rolls back all observations and incident changes from that import.

## Detection and source state

Correlation groups one source, entity, rule and fixed UTC five-minute window. Late observations update their own window. Events from separate sources or separate clock buckets do not merge. This limits cross-source and slow-activity coverage. Evidence shows up to 100 contributing observations, the incident reports the total, and review history survives replays and restarts. Rule confidence is separate from model confidence.

Coverage distinguishes configured sources awaiting a first observation, sources with a distinct live observation within 15 minutes, stale sources, and fixture-only sources. A duplicate does not advance freshness. Fixture coverage appears after fixture replay produces a matching incident. Representative coverage remains pending independently validated data. MCP reports read-only observation and incident totals by source mode when these tables exist.

## Additional source schemas

| Type | Fields | Rule |
| --- | --- | --- |
| endpoint | host ID, signal none/malware/ransomware/privilege_change/lateral_movement, severity low/medium/high | High-severity flagged observations by host |
| email | mailbox ID, signal none/phishing, confidence low/medium/high | High-confidence phishing observations by mailbox |
| egress | peer IP, bytes as a nonnegative integer below 2^40, approved boolean | At least 1 GiB of unapproved bytes to the same peer in a UTC bucket |
| cloud | principal ID, action identity_use/privilege_change, risk normal/elevated | Elevated-risk identity use and privilege changes by principal |

Account, host, mailbox and principal IDs must start with an ASCII letter or digit. Use up to 128 characters and limit punctuation to underscore, dot, at sign, colon, plus and hyphen. The upstream provider supplies the flags. Missing agent, identity or mail visibility limits detection.

```powershell
& $python -B src/soc_runtime.py replay data/telemetry_endpoint_email_egress_cloud.jsonl
```

Coverage shows all 13 families and labels fixture and representative verification independently. Review state reflects the latest attributed review. Filter incidents by rule and live or fixture mode. Connector credentials and representative datasets are supplied separately for each actual deployment.