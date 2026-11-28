import asyncio
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from soc import init_db
from soc_runtime import replay


async def check(path, expected_status, expected_telemetry=None):
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-B", str(ROOT / "src/mcp_server.py")],
        env={**os.environ, "SENTINEL_DB_PATH": str(path)},
    )
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == {"security_summary", "model_validation"}
            counts = await session.call_tool("security_summary")
            assert not counts.isError and counts.structuredContent["status"] == expected_status
            if expected_telemetry:
                for key, value in expected_telemetry.items():
                    assert counts.structuredContent[key] == value
            model = await session.call_tool("model_validation")
            assert not model.isError and model.structuredContent["production_alerting"] == "pending_validation"


class Smoke(unittest.TestCase):
    def test_stdio_and_database_recovery(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "disposable.sqlite3"
            asyncio.run(asyncio.wait_for(check(path, "unavailable"), timeout=20))
            self.assertFalse(path.exists())
            init_db(path)
            asyncio.run(asyncio.wait_for(check(path, "available"), timeout=20))


    def test_telemetry_aggregates(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "disposable.sqlite3"
            with patch("soc_runtime.load_runtime_classifier", return_value=(None, {})):
                replay(path, ROOT / "data/telemetry_network_auth_web.jsonl")
                replay(path, ROOT / "data/telemetry_endpoint_email_egress_cloud.jsonl")
            asyncio.run(asyncio.wait_for(check(path, "available", {
                "observation_counts_by_mode": {"fixture": 27},
                "incident_counts_by_mode": {"fixture": 13},
            }), timeout=20))

if __name__ == "__main__":
    unittest.main(verbosity=2)