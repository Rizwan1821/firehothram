import os, sqlite3, secrets, hashlib, hmac, time, json
from pathlib import Path
from contextlib import contextmanager
from flask import Flask, request, session, abort, jsonify, render_template
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ["FH_SECRET"], SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=os.getenv("FH_HTTPS")=="1",
                  MAX_CONTENT_LENGTH=16384, PERMANENT_SESSION_LIFETIME=1800)
DB = os.getenv("FH_DB", "firehothram.sqlite3")
@contextmanager
def db():
    c=sqlite3.connect(DB, timeout=10)
    c.row_factory=sqlite3.Row
    try:
        with c: yield c
    finally: c.close()

def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS traps(id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, stamp INTEGER, kind TEXT, target TEXT, severity TEXT, digest TEXT, reviewed INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS attempts(source TEXT, stamp INTEGER);
        """)
def record(c,kind,target,severity):
    stamp=int(time.time())
    data=json.dumps([stamp,kind,target,severity],separators=(",",":"))
    c.execute("INSERT INTO events(stamp,kind,target,severity,digest) VALUES(?,?,?,?,?)",
              (stamp,kind,target,severity,hashlib.sha256(data.encode()).hexdigest()))
    c.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10000)")
def auth():
    if not session.get("admin"): abort(401)
def csrf():
    if not hmac.compare_digest(request.headers.get("X-CSRF",""),session.get("csrf","missing")): abort(403)
@app.after_request
def headers(r):
    r.headers.update({"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY",
        "Referrer-Policy":"no-referrer","Cache-Control":"no-store",
        "Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
    return r
@app.get("/")
def home():
    if "csrf" not in session: session["csrf"]=secrets.token_hex(32)
    return render_template("index.html",csrf=session["csrf"],admin=bool(session.get("admin")))
@app.post("/api/login")
def login():
    csrf()
    data=request.get_json(silent=True) or {}
    source=hmac.new(app.secret_key.encode(),(request.remote_addr or "").encode(),hashlib.sha256).hexdigest()
    now=int(time.time())
    with db() as c:
        c.execute("DELETE FROM attempts WHERE stamp<?",(now-300,))
        count=c.execute("SELECT count(*) FROM attempts WHERE source=?",(source,)).fetchone()[0]
        if count>=5: return jsonify(error="Try again later"),429
        c.execute("INSERT INTO attempts VALUES(?,?)",(source,now))
        p=data.get("password")
        if not isinstance(p,str) or len(p)>512 or not check_password_hash(os.environ["FH_PASSWORD_HASH"],p):
            record(c,"login_failure","admin","medium")
            return jsonify(error="Invalid credentials"),401
        c.execute("DELETE FROM attempts WHERE source=?",(source,))
    session.clear()
    session.update(admin=True,csrf=secrets.token_hex(32))
    session.permanent=True
    return jsonify(ok=True)
@app.post("/api/logout")
def logout():
    auth(); csrf(); session.clear(); return jsonify(ok=True)
@app.get("/api/overview")
def overview():
    auth()
    with db() as c:
        return jsonify(traps=[dict(r) for r in c.execute("SELECT * FROM traps ORDER BY name")],
            events=[dict(r) for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200")])
@app.post("/api/traps")
def create_trap():
    auth(); csrf()
    data=request.get_json(silent=True) or {}
    name=data.get("name")
    if not isinstance(name,str) or not 1<=len(name.strip())<=80: abort(400)
    with db() as c:
        if c.execute("SELECT count(*) FROM traps").fetchone()[0]>=100: abort(409)
        tid=secrets.token_urlsafe(18)
        c.execute("INSERT INTO traps VALUES(?,?,1)",(tid,name.strip()))
    return jsonify(id=tid),201
@app.post("/api/traps/<tid>/disable")
def disable(tid):
    auth(); csrf()
    with db() as c:
        if not c.execute("UPDATE traps SET enabled=0 WHERE id=?",(tid,)).rowcount: abort(404)
    return jsonify(ok=True)
@app.get("/trap/<tid>")
def trap(tid):
    with db() as c:
        if c.execute("SELECT 1 FROM traps WHERE id=? AND enabled=1",(tid,)).fetchone():
            record(c,"decoy_access",tid,"high")
    return "Resource unavailable",404
@app.post("/api/events/<int:eid>/review")
def review(eid):
    auth(); csrf()
    with db() as c:
        if not c.execute("UPDATE events SET reviewed=1 WHERE id=?",(eid,)).rowcount: abort(404)
    return jsonify(ok=True)
@app.get("/api/report")
def report():
    auth()
    with db() as c:
        rows=[dict(r) for r in c.execute("SELECT * FROM events ORDER BY id")]
    for r in rows:
        data=json.dumps([r["stamp"],r["kind"],r["target"],r["severity"]],separators=(",",":"))
        r["integrity_ok"]=hmac.compare_digest(r["digest"],hashlib.sha256(data.encode()).hexdigest())
    return jsonify(events=rows, note="Hashes detect accidental changes, not privileged tampering.")
init()
if __name__=="__main__":
    app.run(host="127.0.0.1",port=8000,debug=False)
