"""Poll one authorized directory and send file metadata and sensor health."""
import argparse
import json
import os
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from urllib import error, request
from urllib.parse import urlsplit


class NoRedirect(request.HTTPRedirectHandler):

    def redirect_request(self, *args):
        return None


def open_state(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE IF NOT EXISTS baseline(name TEXT PRIMARY KEY,mtime INTEGER,size INTEGER);
        CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY,nonce TEXT UNIQUE,kind TEXT,name TEXT);
        CREATE TABLE IF NOT EXISTS meta(root TEXT);
        CREATE TABLE IF NOT EXISTS health_clock(slot INTEGER PRIMARY KEY CHECK(slot=1), sent INTEGER);
    """)
    return c


def scan(folder, c):
    current = {}
    with os.scandir(folder) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False): continue
            name = entry.name
            if len(name) > 160 or not name.isprintable() or name != name.strip() or "\\" in name:
                continue
            info = entry.stat(follow_symlinks=False)
            current[name] = (info.st_mtime_ns, info.st_size)
            if len(current) > 5000: raise ValueError("Directory exceeds 5,000 supported files.")
    with c:
        c.execute("BEGIN IMMEDIATE")
        root = c.execute("SELECT root FROM meta").fetchone()
        if root and root[0] != str(folder):
            raise ValueError("State belongs to a different watch directory.")
        old = {n: (m, s) for n, m, s in c.execute("SELECT * FROM baseline")}
        changes = []
        if root:
            for name in sorted(old.keys() | current.keys()):
                if name not in current: kind = "file_removed"
                elif name not in old: kind = "file_created"
                elif current[name] != old[name]: kind = "file_changed"
                else: continue
                changes.append((secrets.token_urlsafe(18), kind, name))
        else:
            c.execute("INSERT INTO meta VALUES(?)", (str(folder), ))
        if c.execute("SELECT count(*) FROM pending").fetchone()[0] + len(changes) > 10000:
            raise ValueError("Pending queue is full. Restore connectivity and retry.")
        c.executemany("INSERT INTO pending(nonce,kind,name) VALUES(?,?,?)", changes)
        c.execute("DELETE FROM baseline")
        c.executemany("INSERT INTO baseline VALUES(?,?,?)", [(n, *v) for n, v in current.items()])


def endpoint(url):
    u = urlsplit(url)
    if u.username or u.password or u.query or u.fragment or u.path not in ("", "/") or not u.hostname:
        raise ValueError("Supply a service origin without credentials, query or path.")
    if u.scheme != "https" and not (u.scheme == "http"
                                    and u.hostname in ("localhost", "127.0.0.1", "::1")):
        raise ValueError("Remote agent connections require HTTPS.")
    return url.rstrip("/") + "/api/ingest"


def post(opener, url, token, payload):
    req = request.Request(url, data=json.dumps(payload).encode(),
                          headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    return opener.open(req, timeout=5)


def flush(c, url, token):
    opener = request.build_opener(NoRedirect())
    for seq, nonce, kind, name in c.execute("SELECT * FROM pending ORDER BY seq LIMIT 100").fetchall():
        with post(opener, url, token, dict(event_id=nonce, kind=kind, name=name)) as response:
            reply = json.loads(response.read(2048))
            if not isinstance(reply, dict) or not (response.status == 201 and type(reply.get("id")) is int
                    or response.status == 200 and reply.get("duplicate") is True):
                raise ValueError("Unexpected acknowledgement.")
        with c:
            c.execute("DELETE FROM pending WHERE seq=?", (seq, ))


def report_health(c, url, token, cadence, scan_ok, delivery_ok):
    stamp = int(time.time())
    last = c.execute("SELECT sent FROM health_clock WHERE slot=1").fetchone()
    if last and 0 <= stamp - last[0] < cadence:
        return
    pending = c.execute("SELECT count(*) FROM pending").fetchone()[0]
    health = dict(cadence=cadence, pending=pending, scan_ok=scan_ok, delivery_ok=delivery_ok)
    try:
        with post(request.build_opener(NoRedirect()), url, token, health) as response:
            if response.status != 204:
                raise ValueError("Unexpected heartbeat acknowledgement.")
    except error.HTTPError as exc:
        # An older console can still accept file events.
        if exc.code != 404:
            raise
        exc.close()
    with c:
        c.execute("INSERT OR REPLACE INTO health_clock VALUES(1,?)", (stamp,))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=int, default=5)
    a = p.parse_args()
    folder = a.folder.resolve(strict=True)
    path = a.state.resolve()
    if not folder.is_dir() or path.is_relative_to(folder) or not 1 <= a.interval <= 86400:
        p.error("Use a directory, external state file and a poll interval from 1 to 86400 seconds.")
    token = os.getenv("FH_AGENT_TOKEN")
    if not token: p.error("Set FH_AGENT_TOKEN.")
    os.umask(0o077)
    url = endpoint(a.url)
    c = open_state(path)
    # Report once per whole number of polling cycles, including when the directory is quiet.
    cadence = ((60 + a.interval - 1) // a.interval) * a.interval
    next_report = 0
    while True:
        scan_ok = delivery_ok = health_ok = True
        try:
            scan(folder, c)
        except (OSError, ValueError, sqlite3.Error) as exc:
            print("Scan:", exc, file=sys.stderr)
            scan_ok = False
        try:
            flush(c, url, token)
        except (OSError, ValueError, sqlite3.Error) as exc:
            print("Delivery:", exc, file=sys.stderr)
            delivery_ok = False
        if time.monotonic() >= next_report:
            try:
                report_health(c, a.url.rstrip("/") + "/api/sensors/heartbeat", token, cadence,
                              scan_ok, delivery_ok)
            except (OSError, ValueError, sqlite3.Error) as exc:
                print("Heartbeat:", exc, file=sys.stderr)
                health_ok = False
            next_report = time.monotonic() + cadence
        if a.once:
            c.close()
            return int(not (scan_ok and delivery_ok and health_ok))
        time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
