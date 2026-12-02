"""Local identities, revocable sessions and two-factor verification."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from functools import wraps

from flask import abort, g, request, session
from store import db, digest, now

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}


def identity():
    sid = session.get("sid")
    if not sid:
        return None
    with db() as c:
        return c.execute(
            """SELECT u.name,u.role FROM sessions s JOIN users u ON s.user=u.name
                         WHERE s.token=? AND s.expires>?""", (digest(sid), now())).fetchone()


def csrf():
    sent = request.headers.get("X-CSRF", "")
    key = session.get("csrf")
    if not key or not hmac.compare_digest(sent.encode(), key.encode()):
        abort(403)


def require(role="viewer"):

    def decorator(fn):

        @wraps(fn)
        def checked(*args, **kwargs):
            g.user = identity()
            if not g.user:
                abort(401)
            if ROLES[g.user["role"]] < ROLES[role]:
                abort(403)
            if request.method != "GET":
                csrf()
            return fn(*args, **kwargs)

        return checked

    return decorator


def start_session(c, name):
    previous = session.get("sid")
    if previous:
        c.execute("DELETE FROM sessions WHERE token=?", (digest(previous), ))
    session.clear()
    sid = secrets.token_urlsafe(32)
    session.update(sid=sid, csrf=secrets.token_hex(32))
    session.permanent = True
    c.execute("DELETE FROM sessions WHERE expires<=?", (now(), ))
    c.execute("INSERT INTO sessions VALUES(?,?,?)", (digest(sid), name, now() + 1800))


def otp_code(secret, step):
    raw = hmac.digest(base64.b32decode(secret), struct.pack(">Q", step), "sha1")
    offset = raw[-1] & 15
    return f"{(int.from_bytes(raw[offset:offset+4],'big') & 0x7fffffff) % 1000000:06d}"


def otp_step(secret, code, last=-1):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    step = int(time.time()) // 30
    for t in (step, step - 1, step + 1):
        if t > last and hmac.compare_digest(otp_code(secret, t), code):
            return t
    return None
