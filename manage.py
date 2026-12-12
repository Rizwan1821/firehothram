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
from settings import ROLES, load_env


def main():
    os.umask(0o077)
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
        if cmd == "backup":
            mode = parser.add_mutually_exclusive_group()
            mode.add_argument("--recipient", help="Public age X25519 recipient for an encrypted bundle.")
            mode.add_argument("--plaintext", action="store_true", help="Create a signed, unencrypted legacy bundle.")
        if cmd == "restore":
            parser.add_argument("destination", type=Path)
            parser.add_argument("--identity", type=Path, help="File containing the private recovery identity.")
    sub.add_parser("backup-keygen", help="Create an offline recovery identity and print its public recipient.").add_argument("file", type=Path)
    sub.add_parser("verify-audit").add_argument("--expect-head")
    sub.add_parser("verify-evidence").add_argument("file", type=Path)
    a = p.parse_args()
    if a.cmd == "backup-keygen":
        from recovery import generate_identity
        print(generate_identity(a.file))
        return
    load_env()
    from identity import otp_step
    from setup_local import password_hash
    from store import DB, audit, db, init, seal, canonical, verify_audit
    from recovery import backup, restore, verify
    if a.cmd == "verify-audit":
        if not Path(DB).is_file():
            raise SystemExit("Database missing. Start the console once.")
        if a.expect_head is not None and not re.fullmatch("[0-9a-f]{64}", a.expect_head):
            p.error("Expected a lowercase SHA-256 checkpoint.")
        with db() as c:
            if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_audit'").fetchone():
                raise SystemExit("Administrative audit unavailable. Start the upgraded console first.")
            try:
                print(json.dumps(verify_audit(c, a.expect_head)))
            except ValueError as error:
                raise SystemExit(str(error)) from None
        return
    if a.cmd == "verify-evidence":
        data = json.loads(a.file.read_bytes())
        if not hmac.compare_digest(seal(canonical(data["payload"])), data["signature"]):
            raise SystemExit("Evidence signature mismatch")
    elif a.cmd == "verify-backup":
        manifest = verify(a.folder)
        if manifest["format"] == 2:
            print("Encrypted payload and signed digest verified. Stage a restore to check database recovery.")
    elif a.cmd == "restore":
        restore(a.folder, a.destination, a.identity)
    elif a.cmd == "backup":
        if not Path(DB).is_file(): raise SystemExit("Database missing. Start the console once.")
        recipient = a.recipient if a.recipient is not None else os.getenv("FH_BACKUP_RECIPIENT")
        if a.plaintext and recipient is not None:
            p.error("A configured FH_BACKUP_RECIPIENT prevents plaintext backup.")
        if not a.plaintext and not recipient:
            p.error("Set FH_BACKUP_RECIPIENT or pass --recipient. Legacy unencrypted backups require --plaintext.")
        backup(a.folder, recipient)
        print("Created encrypted bundle." if recipient is not None else "Created signed plaintext bundle.")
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
            audit(c, "local-owner", a.cmd, a.name, **({"role": a.role} if a.cmd == "add-user" else {}))
    print("Completed", a.cmd)


if __name__ == "__main__":
    main()
