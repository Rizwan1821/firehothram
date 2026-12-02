"""Defensive allow/deny and recovery contracts, all with throwaway state."""
import base64
import concurrent.futures
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

# Preserve test_app's original, isolated bootstrap when discovered alone or together.
from test_app import Flow as _OriginalFlow
del _OriginalFlow
from app import app
from agent.monitor import endpoint, open_state, scan
from decoy import application
from identity import otp_code
from recovery import backup, restore, verify
from store import canonical, db, event_digest, init, now, record, seal
import store


class Operations(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        patcher = patch.object(store, "DB", str(self.root / "ops.sqlite3"))
        patcher.start()
        self.addCleanup(patcher.stop)
        init()
        self.c = app.test_client()
        self.signin()

    def token(self, c):
        with c.session_transaction() as s:
            return {"X-CSRF": s["csrf"]}

    def signin(self, c=None, name="admin", code=None):
        if c is None: c = self.c
        c.get("/")
        return c.post("/api/login",
                      json=dict(username=name, password="test-only-password", code=code),
                      headers=self.token(c))

    def post(self, path, data=None, c=None):
        if c is None: c = self.c
        return c.post(path, json=data or {}, headers=self.token(c))

    def decoy(self):
        tid = self.post("/api/traps", {"name": "Archive"}).json["id"]
        self.c.get("/trap/" + tid)
        return tid

    def case(self):
        return self.c.get("/api/overview").json["cases"][0]

    def client_key(self, scope):
        return self.post("/api/clients", dict(name="workstation", scope=scope)).json

    def send(self, key, nonce="sample_event_001", kind="file_changed", name="ledger.txt"):
        return self.c.post("/api/ingest",
                           headers={"Authorization": "Bearer " + key["token"]},
                           json=dict(event_id=nonce, kind=kind, name=name))

    def test_anonymous_and_csrf_boundaries(self):
        c = app.test_client()
        for path in ("/api/report", "/api/overview", "/api/evidence/1", "/api/cases/1"):
            with self.subTest(path=path):
                self.assertEqual(c.get(path).status_code, 401)
        self.assertEqual(
            c.post("/api/login", json={
                "password": "test-only-password"
            }, headers={
                "X-CSRF": "missing"
            }).status_code, 403)
        self.assertEqual(self.c.post("/api/traps", json={"name": "x"}).status_code, 403)

    def test_logout_invalidates_copy(self):
        cookie = self.c.get_cookie("session").value
        other = app.test_client()
        other.set_cookie("session", cookie)
        self.assertEqual(other.get("/api/report").status_code, 200)
        self.post("/api/logout")
        self.assertEqual(other.get("/api/report").status_code, 401)

    def test_server_expiry(self):
        with db(write=True) as c:
            c.execute("UPDATE sessions SET expires=0")
        self.assertEqual(self.c.get("/api/overview").status_code, 401)

    def test_viewer_analyst_admin(self):
        with db(write=True) as c:
            for role in ("viewer", "analyst"):
                c.execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                          (role, os.environ["FH_PASSWORD_HASH"], role))
        self.decoy()
        for role in ("viewer", "analyst"):
            client = app.test_client()
            self.assertEqual(self.signin(client, role).status_code, 200)
            self.assertEqual(client.get("/api/report").status_code, 200)
            self.assertEqual(
                self.post("/api/clients", dict(scope="feed", name="no"), client).status_code, 403)
            self.assertEqual(
                self.post("/api/events/1/review", {}, client).status_code,
                200 if role == "analyst" else 403)
            self.assertEqual(
                self.post("/api/cases/1/contain", {
                    "version": 1,
                    "note": "test"
                }, client).status_code, 403)

    def test_totp_replay_and_rfc_vector(self):
        key = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(otp_code(key, 1), "287082")
        with db(write=True) as c:
            c.execute("UPDATE users SET otp=?", (key, ))
        self.assertEqual(self.signin(app.test_client()).status_code, 401)
        code = otp_code(key, now() // 30)
        self.assertEqual(self.signin(app.test_client(), code=code).status_code, 200)
        self.assertEqual(self.signin(app.test_client(), code=code).status_code, 401)

    def test_rate_limit_and_auth_correlation(self):
        c = app.test_client()
        c.get("/")
        for _ in range(5):
            self.assertEqual(
                c.post("/api/login", json={
                    "password": "wrong"
                }, headers=self.token(c)).status_code, 401)
        self.assertEqual(self.signin(c).status_code, 429)
        case = self.case()
        self.assertEqual((case["rule"], case["hits"]), ("auth", 5))

    def test_headers_host_and_malformed_json(self):
        r = self.c.get("/")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(self.c.get("/", headers={"Host": "foreign.invalid"}).status_code, 400)
        self.assertEqual(
            self.c.post("/api/traps", json=[1], headers=self.token(self.c)).status_code, 400)
        self.assertEqual(self.post("/api/traps", {"name": "x" * 17000}).status_code, 413)

    def test_disabled_decoy_and_rate_budget(self):
        tid = self.decoy()
        for _ in range(35):
            self.c.get("/trap/" + tid)
        self.assertEqual(self.c.get("/api/overview").json["counts"]["events"], 30)
        self.post("/api/traps/" + tid + "/disable")
        self.assertEqual(self.c.get("/trap/" + tid).status_code, 404)
        self.assertEqual(self.c.get("/api/overview").json["counts"]["events"], 30)

    def test_rule_threshold_disable_and_new_case_after_close(self):
        self.post("/api/rules/decoy", dict(threshold=2, enabled=True))
        tid = self.decoy()
        self.assertEqual(self.c.get("/api/overview").json["cases"], [])
        self.c.get("/trap/" + tid)
        case = self.case()
        self.assertEqual(case["hits"], 2)
        self.post("/api/cases/1", dict(version=case["version"], status="closed", note="Reviewed"))
        for _ in range(2):
            self.c.get("/trap/" + tid)
        self.assertEqual(self.case()["id"], 2)
        self.post("/api/rules/decoy", dict(threshold=1, enabled=False))
        self.c.get("/trap/" + tid)
        self.assertEqual(self.case()["hits"], 2)

    def test_case_conflict_and_scoped_containment(self):
        tid = self.decoy()
        data = dict(version=1, status="investigating", note="Confirmed exercise")
        self.assertEqual(self.post("/api/cases/1", data).status_code, 200)
        self.assertEqual(self.post("/api/cases/1", data).status_code, 409)
        self.assertEqual(
            self.post("/api/cases/1/contain", dict(version=2, note="Retire link")).status_code, 200)
        self.c.get("/trap/" + tid)
        self.assertEqual(self.case()["hits"], 1)
        self.assertEqual(self.c.get("/api/cases/1").json["journal"][-1]["action"], "disabled decoy")

    def test_case_window(self):
        tid = self.decoy()
        with patch("store.now", return_value=now() + 1801), db(write=True) as c:
            record(c, "decoy_access", tid, "high")
        self.assertEqual(len(self.c.get("/api/overview").json["cases"]), 2)

    def test_feed_cursor_scope_and_revocation(self):
        agent = self.client_key("ingest")
        feed = self.client_key("feed")
        self.assertEqual(self.send(feed).status_code, 403)
        self.assertEqual(self.send(agent).status_code, 201)
        self.assertEqual(self.send(agent).json, {"duplicate": True})
        self.assertEqual(self.send(agent, name="../ignore").status_code, 400)
        for token, status in [(agent, 403), (feed, 200)]:
            r = self.c.get("/api/feed", headers={"Authorization": "Bearer " + token["token"]})
            self.assertEqual(r.status_code, status)
        h = {"Authorization": "Bearer " + feed["token"]}
        self.assertEqual(self.c.get("/api/feed?after=1", headers=h).json["events"], [])
        self.assertEqual(self.c.get("/api/feed?after=-1", headers=h).status_code, 400)
        self.post("/api/clients/" + agent["id"] + "/revoke")
        self.assertEqual(self.send(agent).status_code, 401)

    def test_parallel_duplicate(self):
        agent = self.client_key("ingest")

        def submit(_):
            return app.test_client().post("/api/ingest",
                                          headers={
                                              "Authorization": "Bearer " + agent["token"]
                                          },
                                          json=dict(event_id="same_event_001",
                                                    kind="file_created",
                                                    name="new.txt")).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(submit, range(4)))
        self.assertEqual(sorted(results), [200, 200, 200, 201])
        self.assertEqual(self.case()["hits"], 1)

    def test_evidence_integrity_and_independent_retention(self):
        self.decoy()
        self.assertEqual(self.post("/api/cases/1/evidence").status_code, 201)
        snap = self.c.get("/api/evidence/1").json
        self.assertEqual(snap["signature"], seal(canonical(snap["payload"])))
        with db(write=True) as c:
            c.execute("UPDATE events SET target='edited'")
        self.assertFalse(self.c.get("/api/report").json["events"][0]["integrity_ok"])
        self.assertEqual(self.post("/api/cases/1/evidence").status_code, 409)
        with db(write=True) as c:
            c.execute("DELETE FROM events")
        self.assertEqual(self.c.get("/api/evidence/1").json, snap)
        with db(write=True) as c:
            c.execute("UPDATE evidence SET payload='{}'")
        self.assertEqual(self.c.get("/api/evidence/1").status_code, 409)

    def test_backup_restore_revoke_and_reject_corruption(self):
        self.decoy()
        self.client_key("feed")
        b = self.root / "backup"
        backup(b)
        self.assertEqual(verify(b)["format"], 1)
        target = self.root / "restored.sqlite3"
        restore(b, target)
        with closing(sqlite3.connect(target)) as c:
            self.assertEqual(c.execute("SELECT hits FROM cases").fetchone()[0], 1)
            self.assertEqual(c.execute("SELECT count(*) FROM sessions").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT enabled FROM clients").fetchone()[0], 0)
        with self.assertRaises(FileExistsError):
            restore(b, target)
        with (b / "database.sqlite3").open("ab") as f:
            f.write(b"changed")
        with self.assertRaises(ValueError):
            restore(b, self.root / "bad.sqlite3")
        self.assertFalse((self.root / "bad.sqlite3").exists())

    def test_legacy_migration_preserves_ids_and_digests(self):
        with patch.object(store, "DB", str(self.root / "legacy.sqlite3")):
            with db() as c:
                c.executescript(
                    "CREATE TABLE traps(id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1);CREATE TABLE events(id INTEGER PRIMARY KEY,stamp INTEGER,kind TEXT,target TEXT,severity TEXT,digest TEXT,reviewed INTEGER DEFAULT 0);"
                )
                c.execute("INSERT INTO traps VALUES('original','Old',0)")
                c.execute("INSERT INTO events VALUES(19,1,'decoy_access','original','high',?,1)",
                          (event_digest(1, 'decoy_access', 'original', 'high'), ))
            init()
            init()
            self.signin()
            data = self.c.get("/api/overview").json
            self.assertEqual(data["traps"][0]["id"], "original")
            self.assertTrue(data["events"][0]["integrity_ok"])
            self.assertEqual(data["events"][0]["id"], 19)
            self.assertIsNone(data["events"][0]["case_id"])

    def test_poll_baseline_queue_restart_and_transport(self):
        folder = self.root / "watch"
        folder.mkdir()
        c = open_state(self.root / "queue.sqlite3")
        try:
            scan(folder, c)
            item = folder / "fixture.txt"
            item.write_text("x")
            scan(folder, c)
            item.write_text("xx")
            scan(folder, c)
            item.unlink()
            scan(folder, c)
            self.assertEqual([r[0] for r in c.execute("SELECT kind FROM pending ORDER BY seq")],
                             ["file_created", "file_changed", "file_removed"])
        finally:
            c.close()
        c = open_state(self.root / "queue.sqlite3")
        try:
            self.assertEqual(c.execute("SELECT count(*) FROM pending").fetchone()[0], 3)
        finally:
            c.close()
        with self.assertRaises(ValueError):
            endpoint("http://example.org")
        with self.assertRaises(ValueError):
            endpoint("https://user@example.org")

    def test_decoy_listener_excludes_control_routes(self):
        with patch("decoy.http.client.HTTPConnection") as remote:
            for path in ("/", "/api/overview", "/api/ingest", "/trap/invalid"):
                status = []
                response = application({
                    "PATH_INFO": path,
                    "REQUEST_METHOD": "GET"
                }, lambda s, h: status.append(s))
                self.assertEqual(status, ["404 Not Found"])
                self.assertEqual(response, [b"Resource unavailable"])
            remote.assert_not_called()

    def test_retention_keeps_recent_events(self):
        with patch("store.LIMIT", 3), db(write=True) as c:
            for _ in range(5):
                record(c, "file_changed", "a", "medium")
            self.assertEqual([r[0] for r in c.execute("SELECT id FROM events ORDER BY id")], [3, 4, 5])
            self.assertEqual(c.execute("SELECT count(*) FROM context").fetchone()[0], 3)
