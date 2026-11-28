"""Short localhost Waitress load and liveness smoke with disposable data."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.request import Request, urlopen

from test_soc import ROOT, sample

BASE = "http://127.0.0.1:5020"
READ_TOKEN = "local-load-read-token"
INGEST_TOKEN = "local-load-ingest-token"


def call(path, token=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"} if data else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    start = monotonic()
    with urlopen(Request(BASE + path, data=data, headers=headers), timeout=10) as response:
        return response.status, json.load(response), (monotonic() - start) * 1000


def exercise(directory):
    with subprocess.Popen(
        [sys.executable, "-B", "-c",
         "from waitress import serve; from soc import create_app; "
         "serve(create_app(), host='127.0.0.1', port=5020, threads=8)"],
        cwd=ROOT,
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "SENTINEL_DB_PATH": str(Path(directory) / "load.sqlite3"),
            "SENTINEL_READ_TOKEN": READ_TOKEN,
            "SENTINEL_INGEST_TOKEN": INGEST_TOKEN,
        },
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            deadline = monotonic() + 30
            while monotonic() < deadline and process.poll() is None:
                try:
                    if call("/ready")[0] == 200:
                        break
                except OSError:
                    sleep(0.25)
            else:
                raise RuntimeError("Waitress did not become ready.")
            assert call("/health")[0] == 200
            features = sample()
            with ThreadPoolExecutor(max_workers=8) as executor:
                jobs = [
                    executor.submit(call, "/soc/api/events", INGEST_TOKEN, {"features": features})
                    if index % 9 == 0
                    else executor.submit(call, "/soc/api/events", READ_TOKEN)
                    for index in range(72)
                ]
                outcomes = [job.result() for job in jobs]
            assert sum(status == 201 for status, _, _ in outcomes) == 8
            assert sum(status == 200 for status, _, _ in outcomes) == 64
            assert call("/soc/api/events", READ_TOKEN)[1]["total"] == 8
            latency = sorted(elapsed for _, _, elapsed in outcomes)
            print(f"Waitress loopback: 64 reads, 8 writes, 8 durable rows, p95 {latency[68]:.1f} ms")
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(directory)