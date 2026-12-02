"""Local owner operations. Requires OS access to the service configuration."""
import argparse
import base64
import getpass
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from settings import load_env


def main():
    os.umask(0o077)
    load_env()
    from identity import ROLES, otp_step
    from setup_local import password_hash
    from store import db, init, seal, canonical
    from recovery import backup, restore, verify
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    account = sub.add_parser("add-user")
    account.add_argument("name")
    account.add_argument("role", choices=ROLES)
    for cmd in ("password", "enroll-mfa", "reset-mfa"):
        sub.add_parser(cmd).add_argument("name")
    for cmd in ("backup", "verify-backup", "restore"):
        parser = sub.add_parser(cmd)
        parser.add_argument("folder", type=Path)
        if cmd == "restore": parser.add_argument("destination", type=Path)
    sub.add_parser("verify-evidence").add_argument("file", type=Path)
    a = p.parse_args()
    if a.cmd == "verify-evidence":
        data = json.loads(a.file.read_bytes())
        if not hmac.compare_digest(seal(canonical(data["payload"])), data["signature"]):
            raise SystemExit("Evidence signature mismatch")
    elif a.cmd == "verify-backup":
        verify(a.folder)
    elif a.cmd == "restore":
        restore(a.folder, a.destination)
    elif a.cmd == "backup":
        from store import DB
        if not Path(DB).is_file(): raise SystemExit("Database missing. Start the console once.")
        backup(a.folder)
    else:
        init()
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", a.name): p.error("Invalid username.")
        encoded = password_hash() if a.cmd in ("add-user", "password") else None
        seed = None
        step = -1
        if a.cmd == "enroll-mfa":
            seed = base64.b32encode(secrets.token_bytes(20)).decode()
            print("TOTP manual key (SHA1, six digits, 30 seconds):", seed)
            step = otp_step(seed, getpass.getpass("Current code: "))
            if step is None: raise SystemExit("Code mismatch")
        with db(write=True) as c:
            if a.cmd == "add-user":
                c.execute("INSERT INTO users(name,password,role) VALUES(?,?,?)",
                          (a.name, encoded, a.role))
            else:
                if not c.execute("SELECT 1 FROM users WHERE name=?", (a.name, )).fetchone():
                    p.error("Unknown user.")
                if a.cmd == "password":
                    c.execute("UPDATE users SET password=? WHERE name=?", (encoded, a.name))
                else:
                    c.execute("UPDATE users SET otp=?,last_step=? WHERE name=?", (seed, step, a.name))
                c.execute("DELETE FROM sessions WHERE user=?", (a.name, ))
    print("Completed", a.cmd)


if __name__ == "__main__":
    main()
