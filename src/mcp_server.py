"""Read-only Sentinel SOC tools over local MCP stdio."""
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from mcp.server.fastmcp import FastMCP

ROOT = Path(__file__).resolve().parents[1]
mcp = FastMCP("Sentinel SOC")


@mcp.tool(structured_output=True)
def security_summary() -> dict[str, Any]:
    """Report counts by classification, review totals, and storage status."""
    path = Path(os.getenv("SENTINEL_DB_PATH", ROOT / ".secrets/sentinel.sqlite3"))
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as database:
            database.execute("PRAGMA query_only = ON")
            database.execute("BEGIN")
            counts = dict(database.execute("SELECT label, COUNT(*) FROM events GROUP BY label"))
            reviews = database.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
            telemetry = {}
            if database.execute("SELECT 1 FROM sqlite_master WHERE name='telemetry_incidents'").fetchone():
                telemetry = {
                    "observation_counts_by_mode": dict(database.execute(
                        "SELECT mode, COUNT(*) FROM telemetry_observations GROUP BY mode"
                    )),
                    "incident_counts_by_mode": dict(database.execute(
                        "SELECT mode, COUNT(*) FROM telemetry_incidents GROUP BY mode"
                    )),
                }
    except sqlite3.Error:
        return {"status": "unavailable"}
    return {"status": "available", "total": sum(counts.values()), "by_label": counts, "reviews": reviews, **telemetry}


@mcp.tool(structured_output=True)
def model_validation() -> dict[str, Any]:
    """Report historical benchmark evidence and the production acceptance state."""
    try:
        benchmark = json.loads((ROOT / "models/soc_benchmark.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        benchmark = None
    return {
        "production_alerting": "pending_validation",
        "dashboard_classifier": "legacy",
        "historical_candidate_benchmark": benchmark,
    }


if __name__ == "__main__":
    mcp.run(transport="stdio")