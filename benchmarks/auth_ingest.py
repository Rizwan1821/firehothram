"""Measure the serial adapter → Flask test client → SQLite path on disposable synthetic records."""
import argparse
import json
import os
import platform
import secrets
import sqlite3
import statistics
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.security import generate_password_hash

from agent.authlog import normalized


def sample(i, epoch):
    # Every tenth record is a delayed export. All usernames, addresses and identifiers are fixtures.
    stamp = epoch - (3600 if i % 10 == 0 else i % 45)
    if i % 3 == 0:
        return "windows-security", dict(Id=4625, ProviderName="Microsoft-Windows-Security-Auditing",
                                        LogName="Security", RecordId=i + 1,
                                        ObservedAt=datetime.fromtimestamp(stamp, timezone.utc).isoformat())
    if i % 3 == 1:
        return "linux-sshd", {"_COMM": "sshd-session", "__CURSOR": f"synthetic-{i}",
                              "__REALTIME_TIMESTAMP": str(stamp * 1000000),
                              "MESSAGE": f"Failed password for synthetic-{i % 4} from 192.0.2.8 port 4242 ssh2"}
    return "structured", dict(event_type="authentication.failure", record_id=f"fixture-{i}", observed_at=stamp)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--events", type=int, default=1200)
    args = p.parse_args()
    if not 1 <= args.events <= 10000:
        p.error("Choose 1 to 10000 events.")
    with tempfile.TemporaryDirectory() as temp:
        password = secrets.token_urlsafe(32)
        os.environ.update(FH_DB=str(Path(temp) / "bench.sqlite3"), FH_SECRET=secrets.token_hex(48),
                          FH_PASSWORD_HASH=generate_password_hash(password), FH_HOSTS="localhost", FH_HTTPS="0")
        from app import app
        c = app.test_client()
        c.get("/")
        def operator_post(path, body):
            with c.session_transaction() as session:
                headers = {"X-CSRF": session["csrf"]}
            r = c.post(path, headers=headers, json=body)
            if r.status_code not in (200, 201):
                raise RuntimeError(f"{path} returned {r.status_code}")
            return r.json
        operator_post("/api/login", {"password": password})
        credentials = [operator_post("/api/clients", dict(name=f"Synthetic host {i}", scope="ingest"))["token"]
                       for i in range((args.events + 99) // 100)]
        timings = []
        epoch = int(time.time())
        start = time.perf_counter()
        for i in range(args.events):
            tick = time.perf_counter()
            source, row = sample(i, epoch)
            response = c.post("/api/ingest/auth", json=normalized(source, row),
                              headers={"Authorization": "Bearer " + credentials[i // 100]})
            if response.status_code != 201:
                raise RuntimeError(f"Record {i} returned {response.status_code}")
            timings.append((time.perf_counter() - tick) * 1000)
        elapsed = time.perf_counter() - start
        from store import db
        with db() as conn:
            counts = dict(conn.execute("SELECT kind,count(*) FROM events GROUP BY kind").fetchall())
        historical = (args.events + 9) // 10
        if counts.get("historical_auth_failure", 0) != historical or sum(counts.values()) != args.events:
            raise RuntimeError(f"Unexpected stored event counts: {counts}")
        print(json.dumps(dict(events=args.events, sources=3, sensors=len(credentials), counts=counts,
                              seconds=round(elapsed, 3), events_per_second=round(args.events / elapsed, 1),
                              p50_ms=round(statistics.median(timings), 3),
                              p95_ms=round(sorted(timings)[(95 * len(timings) + 99) // 100 - 1], 3),
                              python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                              system=platform.system()), indent=2))


if __name__ == "__main__":
    main()
