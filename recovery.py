"""PHOENIX online backup, signed manifest verification and staged recovery."""
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from store import canonical, db, now, seal


def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def backup(folder):
    folder = Path(folder)
    folder.mkdir(mode=0o700)  # Exclusive destination; a partial folder is never a valid backup.
    dest = folder / "database.sqlite3"
    with db() as src:
        out = sqlite3.connect(dest)
        try:
            src.backup(out)
        finally:
            out.close()
    manifest = {"format": 1, "created": now(), "sha256": file_hash(dest)}
    (folder / "manifest.json").write_bytes(
        canonical({
            "manifest": manifest,
            "mac": seal(canonical(manifest))
        }))
    verify(folder)


def verify(folder):
    folder = Path(folder)
    envelope = json.loads((folder / "manifest.json").read_bytes())
    data = envelope["manifest"]
    if data.get("format") != 1 or not hmac.compare_digest(seal(canonical(data)), envelope["mac"]):
        raise ValueError("Backup manifest signature mismatch")
    path = folder / "database.sqlite3"
    if not hmac.compare_digest(file_hash(path), data["sha256"]):
        raise ValueError("Backup digest mismatch")
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or conn.execute(
                "PRAGMA foreign_key_check").fetchone():
            raise ValueError("Database integrity check failed")
    finally:
        conn.close()
    return data


def restore(folder, dest):
    import shutil
    src = Path(folder) / "database.sqlite3"
    dest = Path(dest)
    if dest.exists() or any(Path(str(dest) + s).exists() for s in ("-wal", "-shm", "-journal")):
        raise FileExistsError("Choose an unused destination.")
    # Verify and recover from a private local copy, including when backup media is removable.
    with tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        stage = Path(stage)
        shutil.copyfile(src, stage / src.name)
        shutil.copyfile(src.parent / "manifest.json", stage / "manifest.json")
        verify(stage)
        conn = sqlite3.connect(stage / src.name)
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            with conn:
                conn.execute("DELETE FROM sessions")
                conn.execute("UPDATE clients SET enabled=0")
                conn.execute("DELETE FROM attempts")
        finally:
            conn.close()
        os.link(stage / src.name, dest)  # Atomic publication, fails if destination already exists.
