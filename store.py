"""SQLite schema and transactional detection pipeline."""
import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import contextmanager

DB = os.getenv("FH_DB", "firehothram.sqlite3")
LIMIT = 10000
RULES = (
    ("decoy", "Decoy opened", "decoy_access", "high", 1),
    ("auth", "Repeated sign-in failure", "login_failure", "medium", 3),
    ("host_auth", "Host authentication failures", "host_auth_failure", "medium", 3),
    ("file", "Watched file changed", "file_changed", "medium", 1),
    ("missing", "Watched file removed", "file_removed", "high", 1),
    ("new", "File appeared", "file_created", "low", 1),
)


def now():
    return int(time.time())


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def seal(payload):
    key = hmac.digest(os.environ["FH_SECRET"].encode(), b"firehothram/evidence/v1", "sha256")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


@contextmanager
def db(write=False):
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA foreign_keys=ON")
        if write:
            c.execute("BEGIN IMMEDIATE")
        with c:
            yield c
    finally:
        c.close()


def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql, args)]


def init():
    with db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS traps(id TEXT PRIMARY KEY,name TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,stamp INTEGER,kind TEXT,target TEXT,severity TEXT,digest TEXT,reviewed INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS attempts(source TEXT,stamp INTEGER);
        CREATE INDEX IF NOT EXISTS attempts_time ON attempts(stamp);
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,password TEXT NOT NULL,role TEXT NOT NULL,otp TEXT,last_step INTEGER DEFAULT -1);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user TEXT REFERENCES users(name),expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY,name TEXT,scope TEXT,token TEXT UNIQUE,enabled INTEGER DEFAULT 1,last_seen INTEGER);
        CREATE TABLE IF NOT EXISTS heartbeats(
            client TEXT PRIMARY KEY REFERENCES clients(id), received INTEGER NOT NULL,
            cadence INTEGER NOT NULL, scan_ok INTEGER NOT NULL, delivery_ok INTEGER NOT NULL,
            pending INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS receipts(client TEXT,nonce TEXT,stamp INTEGER,PRIMARY KEY(client,nonce));
        CREATE INDEX IF NOT EXISTS receipts_time ON receipts(stamp);
        CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY,title TEXT,kind TEXT UNIQUE,severity TEXT,threshold INTEGER,enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY,rule TEXT,target TEXT,title TEXT,severity TEXT,status TEXT,first_seen INTEGER,last_seen INTEGER,hits INTEGER,version INTEGER DEFAULT 1);
        CREATE INDEX IF NOT EXISTS cases_group ON cases(rule,target,last_seen);
        CREATE TABLE IF NOT EXISTS context(event INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,asset TEXT,detail TEXT,case_id INTEGER REFERENCES cases(id));
        CREATE INDEX IF NOT EXISTS context_asset ON context(asset,event);
        CREATE INDEX IF NOT EXISTS cases_active_recent ON cases(last_seen DESC,id DESC) WHERE status!='closed';
        CREATE INDEX IF NOT EXISTS context_case ON context(case_id);
        CREATE TABLE IF NOT EXISTS admin_audit(
            sequence INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, subject TEXT NOT NULL, details TEXT NOT NULL, mac TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY,case_id INTEGER REFERENCES cases(id),stamp INTEGER,actor TEXT,action TEXT,note TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,case_id INTEGER REFERENCES cases(id),stamp INTEGER,actor TEXT,payload TEXT,signature TEXT);
        CREATE INDEX IF NOT EXISTS evidence_case ON evidence(case_id,id DESC);
        CREATE TABLE IF NOT EXISTS buckets(bucket TEXT PRIMARY KEY,window INTEGER,count INTEGER);
        """)
        c.executemany("INSERT OR IGNORE INTO rules(id,title,kind,severity,threshold) VALUES(?,?,?,?,?)",
                      RULES)
        c.execute("INSERT OR IGNORE INTO users(name,password,role) VALUES('admin',?,'admin')",
                  (os.environ["FH_PASSWORD_HASH"], ))


def audit_mac(previous, fields):
    key = hmac.digest(os.environ["FH_SECRET"].encode(), b"firehothram/admin-audit/v1", "sha256")
    return hmac.digest(key, canonical([previous, *fields]), "sha256").hex()


def audit(c, actor, action, subject, **details):
    """Append only inside the transaction that changes the protected resource."""
    if not c.in_transaction:
        raise RuntimeError("Audit requires an active write transaction")
    last = c.execute("SELECT sequence, mac FROM admin_audit ORDER BY sequence DESC LIMIT 1").fetchone()
    sequence, previous = last if last else (0, "0" * 64)
    fields = (sequence + 1, now(), actor, action, subject, canonical(details).decode("ascii"))
    c.execute("INSERT INTO admin_audit VALUES(?,?,?,?,?,?,?)", (*fields, audit_mac(previous, fields)))


def verify_audit(c, expected_head=None):
    """Verify a single consistent snapshot, including an optional earlier trusted checkpoint."""
    previous = "0" * 64
    count = 0
    matched = expected_head is None
    for row in c.execute("SELECT sequence,stamp,actor,action,subject,details,mac FROM admin_audit ORDER BY sequence"):
        fields, mac = row[:-1], row[-1]
        count += 1
        if (fields[0] != count or not isinstance(mac, str) or not mac.isascii()
                or not hmac.compare_digest(audit_mac(previous, fields), mac)):
            raise ValueError(f"Administrative audit mismatch at entry {count}")
        if expected_head is not None and hmac.compare_digest(mac, expected_head):
            matched = True
        previous = mac
    if not matched:
        raise ValueError("Trusted administrative audit checkpoint is missing")
    return {"entries": count, "head": previous if count else None}


def budget(c, bucket, seconds, limit):
    window = now() // seconds
    c.execute(
        """INSERT INTO buckets VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET
               count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window""",
        (bucket, window))
    return c.execute("SELECT count FROM buckets WHERE bucket=?", (bucket, )).fetchone()[0] <= limit


def journal(c, case, actor, action, note=""):
    c.execute("INSERT INTO journal(case_id,stamp,actor,action,note) VALUES(?,?,?,?,?)",
              (case, now(), actor, action, note))


def event_digest(stamp, kind, target, severity, asset=None, detail=None):
    if kind in ("host_auth_failure", "historical_auth_failure"):
        return hashlib.sha256(canonical(["host-auth/v1", stamp, kind, target, severity, asset, detail])).hexdigest()
    return hashlib.sha256(canonical([stamp, kind, target, severity])).hexdigest()


def record(c, kind, target, severity, asset=None, detail=""):
    stamp = now()
    asset = asset or target
    eid = c.execute(
        "INSERT INTO events(stamp,kind,target,severity,digest) VALUES(?,?,?,?,?)",
        (stamp, kind, target, severity, event_digest(stamp, kind, target, severity, asset, detail))).lastrowid
    c.execute("INSERT INTO context(event,asset,detail) VALUES(?,?,?)", (eid, asset, detail))
    rule = c.execute("SELECT * FROM rules WHERE kind=? AND enabled=1", (kind, )).fetchone()
    if rule:
        correlate(c, rule, asset, stamp, eid)
    c.execute("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)",
              (LIMIT, ))
    return eid


def correlate(c, rule, asset, stamp, eid):
    case = c.execute(
        """SELECT id FROM cases WHERE rule=? AND target=? AND status!='closed' AND last_seen>=?
                     ORDER BY id DESC LIMIT 1""", (rule["id"], asset, stamp - 1800)).fetchone()
    if case:
        cid = case[0]
        c.execute("UPDATE cases SET hits=hits+1,last_seen=?,version=version+1 WHERE id=?", (stamp, cid))
        c.execute("UPDATE context SET case_id=? WHERE event=?", (cid, eid))
        return
    candidates = list(
        c.execute(
            """SELECT e.id,e.stamp FROM events e JOIN context x ON x.event=e.id
            WHERE x.asset=? AND e.kind=? AND x.case_id IS NULL AND e.stamp>=? ORDER BY e.id DESC LIMIT ?""",
            (asset, rule["kind"], stamp - 300, rule["threshold"])))
    if len(candidates) < rule["threshold"]:
        return
    cid = c.execute(
        """INSERT INTO cases(rule,target,title,severity,status,first_seen,last_seen,hits)
                    VALUES(?,?,?,?,'open',?,?,?)""",
        (rule["id"], asset, rule["title"], rule["severity"], candidates[-1]["stamp"], stamp,
         len(candidates))).lastrowid
    c.executemany("UPDATE context SET case_id=? WHERE event=?", [(cid, r["id"]) for r in candidates])
    journal(c, cid, "FLARE", "opened")


def event_rows(c, clause="", args=()):
    result = rows(
        c, """SELECT e.*,x.asset,x.detail,x.case_id FROM events e
                  LEFT JOIN context x ON x.event=e.id """ + clause, args)
    for r in result:
        expected = event_digest(r["stamp"], r["kind"], r["target"], r["severity"], r["asset"], r["detail"])
        r["integrity_ok"] = hmac.compare_digest(r["digest"] or "", expected)
    return result


# CHINNU reads existing FLARE cases on demand. Ingestion stays on its original path.
CHINNU_LIMIT = 100
FILE_RULES = {"new", "file", "missing"}


def coordination_cases(c, cid=None):
    if cid is None:
        selection = "WHERE status!='closed' ORDER BY last_seen DESC,id DESC LIMIT ?"
        args = (CHINNU_LIMIT + 1,)
    else:
        selection = "WHERE id=?"
        args = (cid,)
    return rows(c, f"""SELECT k.*,
                 (SELECT count(*) FROM context WHERE case_id=k.id) AS retained,
                 (SELECT id FROM evidence WHERE case_id=k.id ORDER BY id DESC LIMIT 1) AS snapshot,
                 t.enabled AS decoy_enabled
             FROM (SELECT * FROM cases {selection}) AS k
             LEFT JOIN traps t ON k.rule='decoy' AND t.id=k.target
             ORDER BY k.last_seen DESC,k.id DESC""", args)


def recommended_action(case):
    if case["status"] == "closed":
        return None
    if case["retained"] and case["snapshot"] is None:
        return "capture_evidence"
    if case["rule"] == "decoy" and case["snapshot"] and case["decoy_enabled"] and case["hits"] >= 2:
        return "retire_decoy"
    return None


def intelligence_queue(c):
    timestamp = now()
    candidates = coordination_cases(c)
    cases = candidates[:CHINNU_LIMIT]
    by_file = {}
    for case in cases:
        if case["rule"] in FILE_RULES:
            by_file.setdefault(case["target"], []).append(case)
    for case in cases:
        related = []
        if case["rule"] in FILE_RULES:
            related = [other["id"] for other in by_file[case["target"]]
                       if other["rule"] != case["rule"]
                       and abs(other["last_seen"] - case["last_seen"]) <= 1800]
        score = {"high": 50, "medium": 30, "low": 10}.get(case["severity"], 10)
        reasons = [f'{case["severity"].capitalize()} FLARE severity (+{score}).']
        if 0 <= timestamp - case["last_seen"] <= 900:
            score += 10
            reasons.append("Signal received within 15 minutes (+10).")
        if case["hits"] >= 3:
            score += 15
            reasons.append("At least three events in this case (+15).")
        if related:
            score += 20
            reasons.append("Another file rule matched the same sensor and basename within 30 minutes (+20).")
        priority = "Urgent" if score >= 75 else "Elevated" if score >= 50 else "Routine"
        case.update(score=score, priority=priority, reasons=reasons, related=related,
                    recommendation=recommended_action(case))
        if case["rule"] in ("auth", "host_auth"):
            case["attack_reference"] = "T1110 · Brute Force"
    cases.sort(key=lambda case: (case["score"], case["last_seen"], case["id"]), reverse=True)
    return dict(as_of=timestamp, cases=cases, limit=CHINNU_LIMIT, truncated=len(candidates) > len(cases))
