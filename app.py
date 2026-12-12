"""FireHothram operator API. Run through run_local.py or the supplied WSGI service."""
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone

from flask import Flask, abort, g, jsonify, render_template, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

from identity import csrf, identity, otp_step, require, start_session
from store import (audit, budget, canonical, coordination_cases, db, digest, event_rows, init, intelligence_queue,
                   journal, now, recommended_action, record, rows, seal)

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ["FH_SECRET"],
                  SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_SECURE=os.getenv("FH_HTTPS") == "1",
                  SESSION_REFRESH_EACH_REQUEST=False,
                  MAX_CONTENT_LENGTH=16384,
                  PERMANENT_SESSION_LIFETIME=1800,
                  TRUSTED_HOSTS=os.getenv("FH_HOSTS", "localhost,127.0.0.1,[::1]").split(","))
init()


@app.errorhandler(HTTPException)
def problem(err):
    return jsonify(error=err.description if err.code in (400, 409, 422) else err.name), err.code


@app.after_request
def headers(r):
    r.headers.update({
        "X-Content-Type-Options":
        "nosniff",
        "X-Frame-Options":
        "DENY",
        "Referrer-Policy":
        "no-referrer",
        "Cache-Control":
        "no-store",
        "Content-Security-Policy":
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    })
    if app.config["SESSION_COOKIE_SECURE"]:
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Expected a JSON object.")
    return data


def field(data, key, maximum=80):
    value = data.get(key)
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= maximum or not value.isprintable():
        abort(400, "Invalid " + key + ".")
    return value.strip()


@app.get("/")
def home():
    session.setdefault("csrf", secrets.token_hex(32))
    return render_template("index.html", csrf=session["csrf"], user=identity())


@app.post("/api/login")
def login():
    csrf()
    data = body()
    source = hmac.new(app.secret_key.encode(), (request.remote_addr or "").encode(),
                      hashlib.sha256).hexdigest()
    name = data.get("username", "admin")
    password = data.get("password")
    if not isinstance(name, str) or len(name) > 64 or not isinstance(password,
                                                                     str) or len(password) > 512:
        abort(400, "Invalid sign-in fields.")
    with db(write=True) as c:
        c.execute("DELETE FROM attempts WHERE stamp<?", (now() - 300, ))
        if c.execute("SELECT COUNT(*) FROM attempts WHERE source=?",
                     (source, )).fetchone()[0] >= 5 or not budget(c, "login", 60, 120):
            return jsonify(error="Try again later"), 429
        c.execute("INSERT INTO attempts VALUES(?,?)", (source, now()))
        user = c.execute("SELECT * FROM users WHERE name=?", (name, )).fetchone()
        valid = check_password_hash(user["password"] if user else os.environ["FH_PASSWORD_HASH"],
                                    password)
        step = None
        if valid and user and user["otp"]:
            step = otp_step(user["otp"], data.get("code"), user["last_step"])
            valid = step is not None
        if not valid or not user:
            record(c, "login_failure", "admin" if name == "admin" else "operator", "medium", source[:16])
            return jsonify(error="Invalid credentials"), 401
        if step is not None:
            c.execute("UPDATE users SET last_step=? WHERE name=?", (step, name))
        c.execute("DELETE FROM attempts WHERE source=?", (source, ))
        start_session(c, name)
    return jsonify(ok=True)


@app.post("/api/logout")
@require()
def logout():
    with db(write=True) as c:
        c.execute("DELETE FROM sessions WHERE token=?", (digest(session["sid"]), ))
    session.clear()
    return jsonify(ok=True)


@app.get("/api/overview")
@require()
def overview():
    with db() as c:
        counts = {
            key: c.execute(sql).fetchone()[0]
            for key, sql in {
                "events": "SELECT count(*) FROM events",
                "pending": "SELECT count(*) FROM events WHERE reviewed=0",
                "open": "SELECT count(*) FROM cases WHERE status!='closed'",
                "traps": "SELECT count(*) FROM traps WHERE enabled=1"
            }.items()
        }
        return jsonify(
            counts=counts,
            user=dict(g.user),
            traps=rows(c, "SELECT * FROM traps ORDER BY name"),
            events=event_rows(c, "ORDER BY e.id DESC LIMIT 200"),
            cases=rows(c, "SELECT * FROM cases ORDER BY last_seen DESC,id DESC LIMIT 100"),
            rules=rows(c, "SELECT * FROM rules ORDER BY id"),
            clients=rows(c, """SELECT c.id,c.name,c.scope,c.enabled,c.last_seen,
                        h.received AS heartbeat_at,h.pending,h.scan_ok,h.delivery_ok,h.cadence,
                        CASE WHEN c.scope!='ingest' THEN NULL
                             WHEN c.enabled=0 THEN 'revoked'
                             WHEN h.client IS NULL THEN 'unreported'
                             WHEN h.received+3*h.cadence<? THEN 'overdue'
                             WHEN h.scan_ok=0 OR h.delivery_ok=0 THEN 'degraded'
                             ELSE 'reporting' END AS health
                       FROM clients c LEFT JOIN heartbeats h ON h.client=c.id ORDER BY c.name""", (now(),))
            if g.user["role"] == "admin" else [],
            evidence=rows(c, "SELECT id,case_id,actor,stamp FROM evidence ORDER BY id DESC LIMIT 100"))


@app.post("/api/traps")
@require("admin")
def create_trap():
    name = field(body(), "name")
    with db(write=True) as c:
        if c.execute("SELECT count(*) FROM traps").fetchone()[0] >= 100:
            abort(409, "Decoy inventory is full.")
        tid = secrets.token_urlsafe(18)
        c.execute("INSERT INTO traps VALUES(?,?,1)", (tid, name))
        audit(c, g.user["name"], "create-decoy", digest(tid))
    return jsonify(id=tid), 201


@app.post("/api/traps/<tid>/disable")
@require("admin")
def disable(tid):
    with db(write=True) as c:
        if not c.execute("UPDATE traps SET enabled=0 WHERE id=?", (tid, )).rowcount:
            abort(404)
        audit(c, g.user["name"], "disable-decoy", digest(tid))
    return jsonify(ok=True)


@app.get("/trap/<tid>")
def trap(tid):
    with db(write=True) as c:
        if c.execute("SELECT 1 FROM traps WHERE id=? AND enabled=1", (tid, )).fetchone():
            if budget(c, "trap:" + tid, 60, 30):
                record(c, "decoy_access", tid, "high")
    return "Resource unavailable", 404


@app.post("/api/events/<int:eid>/review")
@require("analyst")
def review(eid):
    with db(write=True) as c:
        if not c.execute("UPDATE events SET reviewed=1 WHERE id=?", (eid, )).rowcount:
            abort(404)
    return jsonify(ok=True)


@app.get("/api/report")
@require()
def report():
    with db() as c:
        c.execute("BEGIN")
        return jsonify(
            events=event_rows(c, "ORDER BY e.id"),
            cases=rows(c, "SELECT * FROM cases ORDER BY id"),
            generated_at=now(),
            note=
            "Event digests cover receipt time, kind, target and severity. Host-auth digests also cover sensor asset and observation detail. Case snapshots have separate HMACs."
        )


@app.post("/api/rules/<rid>")
@require("admin")
def rule_update(rid):
    data = body()
    if type(data.get("threshold")) is not int or not 1 <= data["threshold"] <= 20 or type(
            data.get("enabled")) is not bool:
        abort(400, "Threshold must be 1 to 20 and enabled must be boolean.")
    with db(write=True) as c:
        if not c.execute("UPDATE rules SET threshold=?,enabled=? WHERE id=?",
                         (data["threshold"], data["enabled"], rid)).rowcount:
            abort(404)
        audit(c, g.user["name"], "update-rule", rid, threshold=data["threshold"], enabled=data["enabled"])
    return jsonify(ok=True)


def case_detail(c, cid):
    case = c.execute("SELECT * FROM cases WHERE id=?", (cid, )).fetchone()
    if not case:
        abort(404)
    return dict(case=dict(case),
                events=event_rows(c, "WHERE x.case_id=? ORDER BY e.id", (cid, )),
                journal=rows(c, "SELECT * FROM journal WHERE case_id=? ORDER BY id", (cid, )))


@app.get("/api/cases/<int:cid>")
@require()
def case_view(cid):
    with db() as c:
        c.execute("BEGIN")
        return jsonify(case_detail(c, cid))


@app.post("/api/cases/<int:cid>")
@require("analyst")
def transition(cid):
    data = body()
    note = field(data, "note", 500)
    status = data.get("status")
    if status not in ("open", "investigating", "closed") or type(data.get("version")) is not int:
        abort(400, "Invalid workflow fields.")
    with db(write=True) as c:
        cur = c.execute("SELECT status,version FROM cases WHERE id=?", (cid, )).fetchone()
        if not cur: abort(404)
        if cur["version"] != data["version"]:
            abort(409, "Case changed. Refresh and review before saving.")
        if cur["status"] == "closed" and status == "investigating":
            abort(409, "Reopen a closed case first.")
        c.execute("UPDATE cases SET status=?,version=version+1 WHERE id=?", (status, cid))
        journal(c, cid, g.user["name"], status, note)
    return jsonify(ok=True)


@app.post("/api/cases/<int:cid>/contain")
@require("admin")
def contain(cid):
    data = body()
    note = field(data, "note", 500)
    with db(write=True) as c:
        case = c.execute("SELECT * FROM cases WHERE id=?", (cid, )).fetchone()
        if not case: abort(404)
        if case["status"] == "closed" or type(
                data.get("version")) is not int or case["version"] != data["version"]:
            abort(409, "Refresh and select an active case.")
        apply_containment(c, case, note)
    return jsonify(ok=True)


def apply_containment(c, case, note):
    if case["rule"] == "decoy":
        change = c.execute("UPDATE traps SET enabled=0 WHERE id=? AND enabled=1", (case["target"], ))
        action = "disabled decoy"
    elif case["rule"] in ("new", "file", "missing"):
        change = c.execute(
            "UPDATE clients SET enabled=0 WHERE id=? AND scope='ingest' AND enabled=1",
            (case["target"].split("/", 1)[0], ))
        action = "revoked sensor"
    else:
        abort(409, "No scoped containment action for this case.")
    if not change.rowcount: abort(409, "Resource already inactive.")
    c.execute("UPDATE cases SET status='investigating',version=version+1 WHERE id=?", (case["id"], ))
    journal(c, case["id"], g.user["name"], action, note)
    audit(c, g.user["name"], "contain", str(case["id"]), decision=action)


@app.post("/api/cases/<int:cid>/evidence")
@require("analyst")
def capture(cid):
    with db(write=True) as c:
        eid = capture_snapshot(c, cid)
    return jsonify(id=eid), 201


def capture_snapshot(c, cid):
    payload = case_detail(c, cid)
    payload.update(schema=1, captured_at=now(), captured_by=g.user["name"])
    if any(not e["integrity_ok"] for e in payload["events"]):
        abort(409, "An event failed its digest check.")
    raw = canonical(payload)
    if len(raw) > 8_000_000: abort(409, "Snapshot exceeds 8 MB.")
    eid = c.execute("INSERT INTO evidence(case_id,stamp,actor,payload,signature) VALUES(?,?,?,?,?)",
                    (cid, payload["captured_at"], g.user["name"], raw.decode(), seal(raw))).lastrowid
    journal(c, cid, g.user["name"], "captured", "Evidence " + str(eid))
    return eid


@app.get("/api/chinnu")
@require()
def chinnu():
    with db() as c:
        c.execute("BEGIN")
        return jsonify(user=dict(g.user), **intelligence_queue(c))


@app.post("/api/chinnu/cases/<int(max=9223372036854775807):cid>/approve")
@require("admin")
def approve_recommendation(cid):
    data = body()
    note = field(data, "note", 500)
    action = data.get("action")
    if action not in ("capture_evidence", "retire_decoy") or type(data.get("version")) is not int:
        abort(400, "Choose a current recommendation and supply its case version.")
    with db(write=True) as c:
        matching = coordination_cases(c, cid)
        if not matching:
            abort(404)
        case = matching[0]
        if data["version"] != case["version"] or recommended_action(case) != action:
            abort(409, "Recommendation changed. Refresh CHINNU before approving.")
        journal(c, cid, g.user["name"], "CHINNU approved " + action, note)
        audit(c, g.user["name"], "approve-recommendation", str(cid), decision=action)
        if action == "capture_evidence":
            c.execute("UPDATE cases SET version=version+1 WHERE id=?", (cid,))
            return jsonify(evidence_id=capture_snapshot(c, cid)), 201
        snapshot, _ = verified_snapshot(c, case["snapshot"])
        if snapshot["case"]["id"] != cid or snapshot["case"]["target"] != case["target"]:
            abort(409, "Snapshot does not match this case.")
        apply_containment(c, case, note)
    return jsonify(ok=True)


@app.get("/api/evidence/<int:eid>")
@require()
def evidence(eid):
    with db() as c:
        payload, signature = verified_snapshot(c, eid)
    return jsonify(payload=payload, signature=signature, algorithm="HMAC-SHA256")


def verified_snapshot(c, eid):
    item = c.execute("SELECT payload,signature FROM evidence WHERE id=?", (eid, )).fetchone()
    if not item: abort(404)
    if not hmac.compare_digest(seal(item["payload"].encode()), item["signature"]):
        abort(409, "Evidence signature mismatch.")
    return json.loads(item["payload"]), item["signature"]


@app.post("/api/clients")
@require("admin")
def create_client():
    data = body()
    name = field(data, "name")
    scope = data.get("scope")
    if scope not in ("ingest", "feed"): abort(400, "Choose ingest or feed.")
    token = secrets.token_urlsafe(32)
    cid = secrets.token_hex(8)
    with db(write=True) as c:
        if c.execute("SELECT count(*) FROM clients WHERE enabled=1").fetchone()[0] >= 100:
            abort(409, "Client limit reached.")
        c.execute("INSERT INTO clients(id,name,scope,token) VALUES(?,?,?,?)",
                  (cid, name, scope, digest(token)))
        audit(c, g.user["name"], "register-client", cid, scope=scope)
    return jsonify(id=cid, token=token), 201


@app.post("/api/clients/<cid>/revoke")
@require("admin")
def revoke(cid):
    with db(write=True) as c:
        if not c.execute("UPDATE clients SET enabled=0 WHERE id=?", (cid, )).rowcount: abort(404)
        audit(c, g.user["name"], "revoke-client", cid)
    return jsonify(ok=True)


def machine(c, scope):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer ") or len(auth) > 128: abort(401)
    client = c.execute("SELECT * FROM clients WHERE token=? AND enabled=1",
                       (digest(auth[7:]), )).fetchone()
    if not client: abort(401)
    if client["scope"] != scope: abort(403)
    c.execute("UPDATE clients SET last_seen=? WHERE id=?", (now(), client["id"]))
    return client["id"]


@app.post("/api/sensors/heartbeat")
def heartbeat():
    with db(write=True) as c:
        cid = machine(c, "ingest")
        data = body()
        cadence, pending = data.get("cadence"), data.get("pending")
        scan_ok, delivery_ok = data.get("scan_ok"), data.get("delivery_ok")
        if (type(cadence) is not int or not 60 <= cadence <= 86400
                or type(pending) is not int or not 0 <= pending <= 10000
                or type(scan_ok) is not bool or type(delivery_ok) is not bool):
            abort(400, "Invalid heartbeat interval, queue count or poll outcome.")
        if not budget(c, "heartbeat:" + cid, 60, 4):
            return jsonify(error="Rate limited"), 429
        c.execute("""INSERT INTO heartbeats(client,received,cadence,scan_ok,delivery_ok,pending)
                     VALUES(?,?,?,?,?,?) ON CONFLICT(client) DO UPDATE SET
                     received=excluded.received,cadence=excluded.cadence,scan_ok=excluded.scan_ok,
                     delivery_ok=excluded.delivery_ok,pending=excluded.pending""",
                  (cid, now(), cadence, scan_ok, delivery_ok, pending))
    return "", 204


def accept_receipt(c, cid, nonce):
    if not budget(c, "ingest:" + cid, 60, 120):
        return jsonify(error="Rate limited"), 429, {"Retry-After": str(60 - now() % 60)}
    c.execute("DELETE FROM receipts WHERE stamp<?", (now() - 86400,))
    if not c.execute("INSERT OR IGNORE INTO receipts VALUES(?,?,?)", (cid, nonce, now())).rowcount:
        return jsonify(duplicate=True)
    return None


@app.post("/api/ingest/auth")
def ingest_auth():
    with db(write=True) as c:
        cid = machine(c, "ingest")
        data = body()
        source, observed, nonce = data.get("source"), data.get("observed_at"), data.get("event_id")
        stamp = now()
        if (source not in ("windows-security", "linux-sshd", "structured")
                or type(observed) is not int or not 0 <= observed <= stamp + 60
                or not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce)):
            abort(400, "Invalid source, observation time or event ID.")
        reply = accept_receipt(c, cid, "auth/" + nonce)
        if reply is not None:
            return reply
        kind = "host_auth_failure" if stamp - observed <= 300 else "historical_auth_failure"
        detail = "Observed " + datetime.fromtimestamp(observed, timezone.utc).isoformat()
        eid = record(c, kind, source, "medium", cid + "/" + source, detail)
    return jsonify(id=eid), 201


@app.post("/api/ingest")
def ingest():
    with db(write=True) as c:
        cid = machine(c, "ingest")
        data = body()
        nonce = field(data, "event_id", 64)
        target = field(data, "name", 160)
        kind = data.get("kind")
        if kind not in ("file_created", "file_changed",
                        "file_removed") or not re.fullmatch(r"[A-Za-z0-9_-]{12,64}", nonce):
            abort(400, "Invalid sensor event.")
        if any(ch in target for ch in "/\\") or target in (".", ".."): abort(400, "Use a basename.")
        reply = accept_receipt(c, cid, nonce)
        if reply is not None:
            return reply
        level = {"file_created": "low", "file_changed": "medium", "file_removed": "high"}[kind]
        eid = record(c, kind, target, level, cid + "/" + target)
    return jsonify(id=eid), 201


@app.get("/api/feed")
def feed():
    after = request.args.get("after", "0")
    if not re.fullmatch(r"[0-9]{1,18}", after): abort(400, "Invalid cursor.")
    with db(write=True) as c:
        cid = machine(c, "feed")
        if not budget(c, "feed:" + cid, 60, 120): return jsonify(error="Rate limited"), 429
        events = event_rows(c, "WHERE e.id>? ORDER BY e.id LIMIT 100", (int(after), ))
        oldest = c.execute("SELECT min(id) FROM events").fetchone()[0]
    return jsonify(events=events, next=events[-1]["id"] if events else int(after), oldest=oldest)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
