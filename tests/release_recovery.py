"""Exercise a disposable Waitress deployment and online SQLite rollback on Windows."""
from contextlib import closing, contextmanager
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
from shutil import copy2, copytree, ignore_patterns
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from test_soc import ROOT, sample
from soc import init_db, set_account

SERVER = """
import sys
import threading
from waitress import create_server
from soc import create_app

server = create_server(create_app(), host='127.0.0.1', port=0)
print('READY_PORT', server.effective_port, flush=True)
thread = threading.Thread(target=server.run)
thread.start()
try:
    sys.stdin.readline()
finally:
    server.close()
    thread.join(8)
    server.task_dispatcher.shutdown()
    if thread.is_alive():
        raise RuntimeError('Listener did not stop')
"""


@contextmanager
def service(path, directory, read_token, ingest_token, module_root=ROOT, *, server=SERVER, logfile_name="server.log", extra_env=None):
    env = {
        **os.environ,
        "PYTHONPATH": str(module_root / "src"),
        "PYTHONUTF8": "1",
        "SENTINEL_DB_PATH": str(path),
        "SENTINEL_READ_TOKEN": read_token,
        "SENTINEL_INGEST_TOKEN": ingest_token,
        "SENTINEL_SECURE_COOKIE": "0",
    }
    env.update(extra_env or {})
    logfile = directory / logfile_name
    with logfile.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [sys.executable, "-B", "-u", "-c", server],
            stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, env=env, cwd=ROOT,
        )
        try:
            deadline = monotonic() + 45
            while monotonic() < deadline and process.poll() is None:
                ports = [line.split()[-1] for line in logfile.read_text(encoding="utf-8").splitlines() if line.startswith("READY_PORT ")]
                if ports:
                    base = f"http://127.0.0.1:{ports[-1]}"
                    break
                sleep(0.2)
            else:
                raise RuntimeError("Waitress failed to start")
            client = build_opener(HTTPCookieProcessor(CookieJar()))

            def call(route, body=None, token=None):
                headers = {}
                if token:
                    headers["Authorization"] = "Bearer " + token
                if body is not None:
                    headers["Content-Type"] = "application/json"
                request = Request(base + route, data=None if body is None else json.dumps(body).encode(), headers=headers)
                try:
                    with client.open(request, timeout=10) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            yield call
            process.stdin.write(b"stop\n")
            process.stdin.flush()
            assert process.wait(timeout=20) == 0, "Waitress shutdown failed"
            try:
                call("/health")
            except URLError:
                pass
            else:
                raise AssertionError("Waitress still listening after shutdown")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            process.stdin.close()


def verify(directory):
    db = directory / "events.sqlite3"
    restored = directory / "restore.sqlite3"
    username, password, read, ingest = (secrets.token_urlsafe(24) for _ in range(4))
    init_db(db)
    set_account(db, username, password, "analyst")
    api = "/soc/api"
    with service(db, directory, read, ingest) as call:
        assert call("/health")[0] == call("/ready")[0] == 200
        assert call(api + "/events", token=ingest)[0] == 401
        code, event = call(api + "/events", {"features": sample()}, ingest)
        assert code == 201
        event_path = f"{api}/events/{event['id']}"
        assert call(api + "/login", {"username": username, "password": password})[0] == 200
        assert call(event_path + "/reviews", {"verdict": "confirmed", "note": "recovery fixture"})[0] == 201
        with closing(sqlite3.connect(db)) as source, closing(sqlite3.connect(restored)) as target:
            source.backup(target)
        assert call(api + "/events", {"features": sample()}, ingest)[0] == 201
    with service(db, directory, read, ingest) as call:
        assert call("/ready")[0] == 200
        assert call(api + "/events", token=read)[1]["total"] == 2
    with service(restored, directory, read, ingest) as call:
        assert call("/ready")[0] == 200
        assert call(api + "/events", token=read)[1]["total"] == 1
        assert call(event_path, token=read)[1]["reviews"][0]["analyst"] == username
    missing = directory / "missing-classifier"
    (missing / "src").mkdir(parents=True)
    (missing / "models").mkdir()
    copy2(ROOT / "src/soc.py", missing / "src/soc.py")
    copy2(ROOT / "src/deploy.py", missing / "src/deploy.py")
    copy2(ROOT / "models/feature_order.json", missing / "models/feature_order.json")
    copytree(ROOT / "src/services", missing / "src/services", ignore=ignore_patterns("__pycache__"))
    with service(db, directory, read, ingest, module_root=missing) as call:
        assert call("/health")[0] == 200
        assert call("/ready")[0] == 503
        assert call(api + "/events", token=read)[1]["total"] == 2
        assert call(api + "/events", {"features": sample()}, ingest)[0] == 503
    invalid = {
        "SENTINEL_SECURE_COOKIE": "tru",
        "SENTINEL_DB_PATH": str(db / "unusable.sqlite3"),
        "SENTINEL_READ_TOKEN": ingest,
    }
    for setting, value in invalid.items():
        env = {
            **os.environ, "SENTINEL_SECURE_COOKIE": "0",
            "SENTINEL_DB_PATH": str(db), "SENTINEL_READ_TOKEN": read, "SENTINEL_INGEST_TOKEN": ingest,
            "PYTHONPATH": str(ROOT / "src"),
            setting: value,
        }
        result = subprocess.run(
            [sys.executable, "-B", "-c", "from soc import create_app; create_app()"],
            env=env, capture_output=True, timeout=20, cwd=ROOT,
        )
        assert result.returncode and ingest.encode() not in result.stderr
    with service(db, directory, read, ingest) as call:
        assert call("/ready")[0] == 200
        assert call(api + "/events", token=read)[1]["total"] == 2
    print("Waitress startup/shutdown, disk restart, attributed review, online backup/restore, invalid configuration, missing artifact degradation and recovery passed.")


if __name__ == "__main__":
    with TemporaryDirectory() as temporary:
        verify(Path(temporary))