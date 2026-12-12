import base64
import json
import concurrent.futures
import os
import sqlite3
import subprocess
import sys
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
from recovery import backup, generate_identity, restore, verify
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

    def test_audit_verifies_prior_checkpoint_and_detects_changed_history(self):
        with db() as c:
            self.assertEqual(store.verify_audit(c), {"entries": 0, "head": None})
        client = self.client_key("ingest")
        with db() as c:
            first = store.verify_audit(c)
        self.assertEqual(self.post("/api/clients/" + client["id"] + "/revoke").status_code, 200)
        self.assertEqual(self.post("/api/rules/auth", {"threshold": 4, "enabled": True}).status_code, 200)
        self.assertEqual(self.post("/api/rules/unknown", {"threshold": 1, "enabled": True}).status_code, 404)
        tid = self.decoy()
        self.assertEqual(self.post("/api/traps/" + tid + "/disable").status_code, 200)
        with db() as c:
            final = store.verify_audit(c, first["head"])
            self.assertEqual(final["entries"], 5)
            rows = store.rows(c, "SELECT * FROM admin_audit ORDER BY sequence")
            self.assertEqual([r["action"] for r in rows], ["register-client", "revoke-client",
                             "update-rule", "create-decoy", "disable-decoy"])
            self.assertNotIn(client["token"], json.dumps(rows))
            self.assertNotIn(tid, json.dumps(rows))
            with patch.dict(os.environ, {"FH_SECRET": "different-test-secret"}):
                with self.assertRaises(ValueError):
                    store.verify_audit(c)
        with db(write=True) as c:
            c.execute("DELETE FROM admin_audit WHERE sequence=5")
            with self.assertRaisesRegex(ValueError, "checkpoint"):
                store.verify_audit(c, final["head"])
            c.execute("UPDATE admin_audit SET actor='changed' WHERE sequence=2")
            with self.assertRaisesRegex(ValueError, "entry 2"):
                store.verify_audit(c)

    def test_administrative_audit_is_transactional_and_serializes_writers(self):
        with self.assertRaises(RuntimeError):
            with db(write=True) as c:
                store.audit(c, "test", "fixture", "rollback")
                raise RuntimeError("rollback")
        with db() as c:
            self.assertEqual(store.verify_audit(c)["entries"], 0)
            with self.assertRaises(RuntimeError):
                store.audit(c, "test", "fixture", "missing transaction")
        def append(index):
            with db(write=True) as c:
                store.audit(c, "test", "fixture", str(index))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(append, range(16)))
        init()
        with db() as c:
            self.assertEqual(store.verify_audit(c)["entries"], 16)
        with db(write=True) as c:
            c.execute("DELETE FROM admin_audit WHERE sequence=4")
            with self.assertRaisesRegex(ValueError, "entry 4"):
                store.verify_audit(c)

    def test_verify_audit_cli_and_local_account_changes(self):
        env = dict(os.environ, FH_DB=store.DB, FH_ENV_FILE=str(self.root / "absent.env"))
        def command(*args):
            return subprocess.run([sys.executable, "manage.py", *args], env=env,
                                  capture_output=True, timeout=20)
        self.assertEqual(command("reset-mfa", "admin").returncode, 0)
        result = command("verify-audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        checkpoint = json.loads(result.stdout)
        self.assertEqual(checkpoint["entries"], 1)
        self.assertEqual(command("verify-audit", "--expect-head", checkpoint["head"]).returncode, 0)
        for invalid in ("0" * 64, "invalid"):
            self.assertNotEqual(command("verify-audit", "--expect-head", invalid).returncode, 0)
        with db() as c:
            row = c.execute("SELECT actor,action,subject,details FROM admin_audit").fetchone()
            self.assertEqual(tuple(row), ("local-owner", "reset-mfa", "admin", "{}"))

    def test_backup_cli_requires_explicit_mode_and_respects_configured_encryption(self):
        folder = self.root / "bundle"
        env = dict(os.environ, FH_DB=store.DB, FH_ENV_FILE=str(self.root / "absent.env"))
        env.pop("FH_BACKUP_RECIPIENT", None)
        command = [sys.executable, "manage.py", "backup", str(folder)]

        def invoke(*flags):
            return subprocess.run([*command, *flags], env=env, capture_output=True, timeout=20)

        self.assertEqual(invoke().returncode, 2)
        self.assertFalse(folder.exists())
        env["FH_BACKUP_RECIPIENT"] = generate_identity(self.root / "offline.key")
        self.assertEqual(invoke("--plaintext").returncode, 2)
        self.assertFalse(folder.exists())
        self.assertEqual(invoke().returncode, 0)
        self.assertEqual(verify(folder)["format"], 2)
        env.pop("FH_BACKUP_RECIPIENT")
        command[-1] = str(self.root / "legacy")
        self.assertEqual(invoke("--plaintext").returncode, 0)
        self.assertEqual(verify(self.root / "legacy")["format"], 1)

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

    def test_host_auth_receipts_isolate_sensors_history_and_scopes(self):
        sensor, other, feed = (self.client_key(scope) for scope in ("ingest", "ingest", "feed"))
        t = now()
        def submit(client, number, observed, source="structured"):
            return self.c.post("/api/ingest/auth", headers={"Authorization": "Bearer " + client["token"]},
                               json=dict(source=source, observed_at=observed, event_id=f"{number:064x}"))
        self.assertEqual(submit(feed, 1, t).status_code, 403)
        self.assertEqual(submit(sensor, 2, t + 100).status_code, 400)
        self.assertEqual(submit(sensor, 3, t, source="other").status_code, 400)
        self.assertEqual(submit(sensor, 2, t - 3600).status_code, 201)
        self.assertEqual(submit(sensor, 2, t - 3600).json, {"duplicate": True})
        for owner, number in ((sensor, 4), (other, 4), (sensor, 5)):
            self.assertEqual(submit(owner, number, t).status_code, 201)
        self.assertEqual(self.c.get("/api/chinnu").json["cases"], [])
        self.assertEqual(submit(sensor, 6, t).status_code, 201)
        case = self.c.get("/api/chinnu").json["cases"][0]
        self.assertEqual((case["rule"], case["hits"], case["target"]),
                         ("host_auth", 3, sensor["id"] + "/structured"))
        self.assertIn("T1110", case["attack_reference"])
        event = self.c.get(f"/api/cases/{case['id']}").json["events"][0]
        self.assertTrue(event["integrity_ok"])
        with db(write=True) as c:
            c.execute("UPDATE context SET detail='changed observation' WHERE event=?", (event["id"],))
        self.assertEqual(self.post(f"/api/cases/{case['id']}/evidence").status_code, 409)
        self.assertEqual(self.post(f"/api/cases/{case['id']}/contain",
                                   dict(version=case["version"], note="Review")).status_code, 409)
        self.post("/api/clients/" + sensor["id"] + "/revoke")
        self.assertEqual(submit(sensor, 7, t).status_code, 401)

    def test_sensor_health_transitions_do_not_create_incidents(self):
        agent = self.client_key("ingest")
        route = "/api/sensors/heartbeat"
        headers = {"Authorization": "Bearer " + agent["token"]}
        sample = dict(cadence=60, pending=0, scan_ok=True, delivery_ok=True)

        def sensor():
            return self.c.get("/api/overview").json["clients"][0]

        self.assertEqual(sensor()["health"], "unreported")
        stamp = now()
        with patch("app.now", return_value=stamp):
            self.assertEqual(self.c.post(route, json=sample, headers=headers).status_code, 204)
        self.assertEqual(sensor()["health"], "reporting")
        with patch("app.now", return_value=stamp + 180):
            self.assertEqual(sensor()["health"], "reporting")
        with patch("app.now", return_value=stamp + 181):
            self.assertEqual(sensor()["health"], "overdue")
        self.assertEqual(self.c.post(route, json={**sample, "scan_ok": False, "pending": 8},
                                     headers=headers).status_code, 204)
        self.assertEqual((sensor()["health"], sensor()["pending"]), ("degraded", 8))
        self.assertEqual(self.c.get("/api/overview").json["counts"]["events"], 0)
        self.post("/api/clients/" + agent["id"] + "/revoke")
        self.assertEqual(sensor()["health"], "revoked")
        self.assertEqual(self.c.post(route, json=sample, headers=headers).status_code, 401)

    def test_heartbeat_validation_scope_and_independent_budget(self):
        agent, feed = self.client_key("ingest"), self.client_key("feed")
        route = "/api/sensors/heartbeat"
        headers = {"Authorization": "Bearer " + agent["token"]}
        sample = dict(cadence=60, pending=0, scan_ok=True, delivery_ok=True)
        self.assertEqual(self.c.post(route, json=sample).status_code, 401)
        self.assertEqual(self.c.post(route, json=sample, headers={
            "Authorization": "Bearer " + feed["token"]}).status_code, 403)
        for invalid in ({"cadence": 1}, {"cadence": 86401}, {"pending": True}, {"pending": 10001},
                        {"pending": -1}, {"scan_ok": 1}, {"delivery_ok": None}):
            self.assertEqual(self.c.post(route, json={**sample, **invalid}, headers=headers).status_code, 400)
        with patch("store.now", return_value=now()):
            for _ in range(4):
                self.assertEqual(self.c.post(route, json=sample, headers=headers).status_code, 204)
            self.assertEqual(self.c.post(route, json=sample, headers=headers).status_code, 429)
            self.assertEqual(self.send(agent).status_code, 201)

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

    def test_encrypted_recovery_restarts_with_signed_evidence_and_revoked_credentials(self):
        key = self.root / "offline.agekey"
        recipient = generate_identity(key)
        with self.assertRaises(FileExistsError):
            generate_identity(key)
        self.decoy()
        case = self.case()
        evidence_id = self.post(f"/api/cases/{case['id']}/evidence").json["id"]
        machine = self.client_key("ingest")
        bundle = self.root / "archive"
        with db() as c:
            checkpoint = store.verify_audit(c)
        self.assertEqual(checkpoint["entries"], 2)
        backup(bundle, recipient)
        self.assertEqual({p.name for p in bundle.iterdir()}, {"database.sqlite3.age", "manifest.json"})
        self.assertEqual(verify(bundle)["format"], 2)
        self.assertTrue((bundle / "database.sqlite3.age").read_bytes().startswith(b"age-encryption.org/v1"))
        dest = self.root / "recovered.sqlite3"
        restore(bundle, dest, key)
        if os.name == "posix":
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        with patch.object(store, "DB", str(dest)):
            init()
            with db() as c:
                self.assertEqual(store.verify_audit(c, checkpoint["head"]), checkpoint)
            self.assertEqual(self.c.get("/api/overview").status_code, 401)
            self.assertEqual(self.send(machine).status_code, 401)
            self.assertEqual(self.signin().status_code, 200)
            self.assertEqual(self.case()["id"], case["id"])
            self.assertEqual(self.c.get(f"/api/evidence/{evidence_id}").json["payload"]["case"]["id"], case["id"])
        with self.assertRaises(FileExistsError):
            restore(bundle, dest, key)

    def test_encrypted_restore_rejects_wrong_keys_and_corruption_before_publication(self):
        key, other = self.root / "key", self.root / "other"
        bundle, dest = self.root / "bundle", self.root / "restore"
        generate_identity(other)
        with self.assertRaises(ValueError):
            backup(bundle, "")
        self.assertFalse(bundle.exists())
        backup(bundle, generate_identity(key))
        for identity in (None, other):
            with self.assertRaises(ValueError):
                restore(bundle, dest, identity)
            self.assertFalse(dest.exists())
        other.write_text("invalid-private-material")
        with self.assertRaisesRegex(ValueError, "Expected one native") as err:
            restore(bundle, dest, other)
        self.assertNotIn("invalid-private-material", str(err.exception))
        payload = bundle / "database.sqlite3.age"
        payload.write_bytes(payload.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            restore(bundle, dest, key)
        self.assertFalse(dest.exists())
        self.assertFalse(any(p.name.startswith("tmp") for p in self.root.iterdir()))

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

    def test_chinnu_correlates_matching_file_rules_and_explains_priority(self):
        first = self.client_key("ingest")
        second = self.client_key("ingest")
        self.send(first, kind="file_created")
        self.send(first, kind="file_removed", nonce="sample_event_002")
        self.send(second, kind="file_changed")
        self.send(first, kind="file_changed", name="different.txt", nonce="sample_event_003")
        queue = self.c.get("/api/chinnu").json
        self.assertFalse(queue["truncated"])
        top = queue["cases"][0]
        self.assertEqual((top["id"], top["score"], top["priority"], top["related"]), (2, 80, "Urgent", [1]))
        self.assertEqual((top["retained"], top["recommendation"]), (1, "capture_evidence"))
        self.assertIn("same sensor and basename", " ".join(top["reasons"]))
        by_id = {r["id"]: r for r in queue["cases"]}
        self.assertEqual(by_id[1]["related"], [2])
        self.assertEqual(by_id[3]["related"], [])
        self.assertEqual(by_id[4]["related"], [])
        # Last receipts exactly 30 minutes apart qualify. One second more does not.
        with db(write=True) as c:
            c.execute("UPDATE cases SET last_seen=? WHERE id=1", (top["last_seen"] - 1800,))
        self.assertEqual(self.c.get("/api/chinnu").json["cases"][0]["related"], [1])
        with db(write=True) as c:
            c.execute("UPDATE cases SET last_seen=last_seen-1 WHERE id=1")
        with patch("store.now", return_value=top["last_seen"] + 901):
            refreshed = self.c.get("/api/chinnu").json["cases"][0]
        self.assertEqual((refreshed["related"], refreshed["score"], refreshed["priority"]), ([], 50, "Elevated"))

    def test_chinnu_empty_bounded_closed_and_read_only(self):
        self.assertEqual(self.c.get("/api/chinnu").json["cases"], [])
        tid = self.decoy()
        with db(write=True) as c:
            for i in range(105):
                record(c, "file_changed", str(i), "medium", "device/" + str(i))
            c.execute("UPDATE cases SET status='closed' WHERE id=106")
        queue = self.c.get("/api/chinnu").json
        self.assertTrue(queue["truncated"])
        self.assertEqual(len(queue["cases"]), 100)
        self.assertEqual({r["id"] for r in queue["cases"]}, set(range(6, 106)))
        with db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT count(*) FROM journal").fetchone()[0], 106)
            self.assertEqual(c.execute("SELECT enabled FROM traps WHERE id=?", (tid,)).fetchone()[0], 1)

    def test_chinnu_approval_requires_admin_session_csrf_and_reason(self):
        self.decoy()
        route = "/api/chinnu/cases/1/approve"
        data = dict(action="capture_evidence", version=1, note="Approved retention")
        anonymous = app.test_client()
        self.assertEqual(anonymous.get("/api/chinnu").status_code, 401)
        key = self.client_key("feed")
        bearer = {"Authorization": "Bearer " + key["token"]}
        self.assertEqual(anonymous.get("/api/chinnu", headers=bearer).status_code, 401)
        self.assertEqual(anonymous.post(route, headers=bearer, json=data).status_code, 401)
        self.assertEqual(self.c.post(route, json=data).status_code, 403)
        for role in ("viewer", "analyst"):
            with db(write=True) as c:
                c.execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                          (role, os.environ["FH_PASSWORD_HASH"], role))
            client = app.test_client()
            self.signin(client, role)
            self.assertEqual(client.get("/api/chinnu").status_code, 200)
            self.assertEqual(self.post(route, data, client).status_code, 403)
        for changes in ({"note": " "}, {"action": "revoke_sensor"}, {"version": True}):
            self.assertEqual(self.post(route, {**data, **changes}).status_code, 400)
        self.assertEqual(self.post(route, {**data, "action": "retire_decoy"}).status_code, 409)
        for unknown in (999, 2**63):
            self.assertEqual(self.post(f"/api/chinnu/cases/{unknown}/approve", data).status_code, 404)
        self.assertEqual(len(self.c.get("/api/cases/1").json["journal"]), 1)

    def test_chinnu_approval_captures_then_retires_only_the_linked_decoy(self):
        tid = self.decoy()
        other = self.decoy()
        route = "/api/chinnu/cases/1/approve"
        capture = dict(action="capture_evidence", version=1, note="Preserve fixture evidence")
        self.c.get("/trap/" + tid)
        self.assertEqual(self.post(route, capture).status_code, 409)
        capture["version"] = 2
        response = self.post(route, capture)
        self.assertEqual(response.status_code, 201)
        envelope = self.c.get("/api/evidence/" + str(response.json["evidence_id"])).json
        self.assertEqual(envelope["signature"], seal(canonical(envelope["payload"])))
        self.assertEqual(envelope["payload"]["journal"][-1]["action"], "CHINNU approved capture_evidence")
        self.assertEqual(self.post(route, capture).status_code, 409)
        case = next(c for c in self.c.get("/api/chinnu").json["cases"] if c["id"] == 1)
        self.assertEqual(case["recommendation"], "retire_decoy")
        retire = dict(action="retire_decoy", version=case["version"], note="Placement decommissioned")
        self.assertEqual(self.post(route, retire).status_code, 200)
        self.assertEqual(self.post(route, retire).status_code, 409)
        with db() as c:
            self.assertEqual(dict(c.execute("SELECT id,enabled FROM traps")), {tid: 0, other: 1})
        actions = self.c.get("/api/cases/1").json["journal"]
        self.assertEqual(actions[-2]["action"], "CHINNU approved retire_decoy")
        self.assertEqual((actions[-2]["actor"], actions[-2]["note"]), ("admin", retire["note"]))
        self.assertEqual(actions[-1]["action"], "disabled decoy")

    def test_chinnu_rechecks_live_state_and_rolls_back_on_evidence_failure(self):
        tid = self.decoy()
        self.c.get("/trap/" + tid)
        route = "/api/chinnu/cases/1/approve"
        data = dict(action="capture_evidence", version=2, note="Preserve the evidence")
        with db(write=True) as c:
            original = c.execute("SELECT digest FROM events WHERE id=1").fetchone()[0]
            c.execute("UPDATE events SET digest='damaged' WHERE id=1")
        self.assertEqual(self.post(route, data).status_code, 409)
        self.assertEqual(self.case()["version"], 2)
        self.assertEqual(len(self.c.get("/api/cases/1").json["journal"]), 1)
        with db(write=True) as c:
            c.execute("UPDATE events SET digest=? WHERE id=1", (original,))
        self.post("/api/cases/1/evidence")
        self.assertEqual(self.post(route, data).status_code, 409)
        data["action"] = "retire_decoy"
        with db(write=True) as c:
            c.execute("UPDATE evidence SET payload='{}'")
        self.assertEqual(self.post(route, data).status_code, 409)
        self.assertEqual(self.c.get("/api/overview").json["traps"][0]["enabled"], 1)
        self.post("/api/traps/" + tid + "/disable")
        self.assertEqual(self.post(route, data).status_code, 409)
        self.post("/api/cases/1", dict(status="closed", version=2, note="Exercise complete"))
        self.assertEqual(self.post(route, {**data, "version": 3}).status_code, 409)
        self.assertEqual(self.c.get("/api/chinnu").json["cases"], [])

    def test_chinnu_concurrent_approval_creates_one_signed_snapshot(self):
        self.decoy()
        cookie = self.c.get_cookie("session").value
        csrf = self.token(self.c)

        def approve(_):
            client = app.test_client()
            client.set_cookie("session", cookie)
            return client.post("/api/chinnu/cases/1/approve", headers=csrf,
                               json=dict(action="capture_evidence", version=1, note="Preserve")).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(approve, range(2))), [201, 409])
        self.assertEqual(len(self.c.get("/api/overview").json["evidence"]), 1)
        self.assertEqual(len(self.c.get("/api/cases/1").json["journal"]), 3)

    def test_chinnu_retention_does_not_invent_evidence(self):
        self.decoy()
        with db(write=True) as c:
            c.execute("DELETE FROM events")
        case = self.c.get("/api/chinnu").json["cases"][0]
        self.assertEqual((case["hits"], case["retained"], case["recommendation"]), (1, 0, None))
