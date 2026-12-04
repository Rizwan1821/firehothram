"""PHOENIX online snapshots, signed bundle verification and staged recovery."""
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from pyrage import DecryptError, IdentityError, RecipientError, decrypt_io, encrypt_io, x25519

from store import canonical, db, now, seal

PAYLOADS = {1: "database.sqlite3", 2: "database.sqlite3.age"}


def generate_identity(path):
    key = x25519.Identity.generate()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(str(key) + "\n")
    return str(key.to_public())


def load_identity(path):
    if path is None:
        raise ValueError("Encrypted restore requires --identity FILE.")
    with Path(path).open("rb") as f:
        raw = f.read(8193)
    if len(raw) > 8192:
        raise ValueError("Invalid recovery identity file.")
    try:
        keys = [line.strip() for line in raw.decode("ascii").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
        if len(keys) == 1:
            return x25519.Identity.from_str(keys[0])
    except (UnicodeError, IdentityError):
        pass
    raise ValueError("Expected one native age X25519 identity in the file.")


def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_database(path):
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        if (conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
                or conn.execute("PRAGMA foreign_key_check").fetchone()):
            raise ValueError("Database integrity check failed")


def snapshot(path):
    with db() as src, closing(sqlite3.connect(path)) as out:
        src.backup(out)
    check_database(path)


def backup(folder, recipient=None):
    folder = Path(folder)
    try:
        key = x25519.Recipient.from_str(recipient) if recipient is not None else None
    except RecipientError:
        raise ValueError("Expected a public age X25519 recipient.") from None
    version = 2 if key is not None else 1
    folder.mkdir(mode=0o700)
    dest = folder / PAYLOADS[version]
    if key is None:
        snapshot(dest)
    else:
        # Keep plaintext beside the protected live DB, including when backing up to removable media.
        from store import DB
        with tempfile.TemporaryDirectory(dir=Path(DB).resolve().parent) as staging:
            plain = Path(staging) / PAYLOADS[1]
            snapshot(plain)
            with plain.open("rb") as reader, dest.open("xb") as writer:
                encrypt_io(reader, writer, [key])
    manifest = {"format": version, "created": now(), "sha256": file_hash(dest)}
    (folder / "manifest.json").write_bytes(canonical({"manifest": manifest, "mac": seal(canonical(manifest))}))
    verify(folder)


def read_manifest(folder):
    with (folder / "manifest.json").open("rb") as f:
        raw = f.read(4097)
    if len(raw) > 4096:
        raise ValueError("Backup manifest too large")
    envelope = json.loads(raw)
    if not isinstance(envelope, dict):
        raise ValueError("Malformed backup manifest")
    data, mac = envelope.get("manifest"), envelope.get("mac")
    if (not isinstance(data, dict) or not isinstance(mac, str) or not mac.isascii()
            or not hmac.compare_digest(seal(canonical(data)), mac)):
        raise ValueError("Backup manifest signature mismatch")
    if type(data.get("format")) is not int or data["format"] not in PAYLOADS:
        raise ValueError("Unsupported backup format")
    return data


def verify(folder):
    folder = Path(folder)
    data = read_manifest(folder)
    path = folder / PAYLOADS[data["format"]]
    if not hmac.compare_digest(file_hash(path), data["sha256"]):
        raise ValueError("Backup digest mismatch")
    if data["format"] == 1:
        check_database(path)
    return data


def restore(folder, dest, identity=None):
    folder, dest = Path(folder), Path(dest)
    if dest.exists() or any(Path(str(dest) + s).exists() for s in ("-wal", "-shm", "-journal")):
        raise FileExistsError("Choose an unused destination.")
    with tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        stage = Path(stage)
        with (folder / "manifest.json").open("rb") as f:
            (stage / "manifest.json").write_bytes(f.read(4097))
        version = read_manifest(stage)["format"]
        name = PAYLOADS[version]
        shutil.copyfile(folder / name, stage / name)
        verify(stage)
        plain = stage / PAYLOADS[1]
        if version == 2:
            key = load_identity(identity)
            try:
                with (stage / name).open("rb") as reader, plain.open("xb") as writer:
                    decrypt_io(reader, writer, [key])
            except DecryptError:
                raise ValueError("Recovery identity or encrypted payload is invalid.") from None
            check_database(plain)
        os.chmod(plain, 0o600)
        with closing(sqlite3.connect(plain)) as conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            with conn:
                conn.execute("DELETE FROM sessions")
                conn.execute("UPDATE clients SET enabled=0")
                conn.execute("DELETE FROM attempts")
        os.link(plain, dest)  # Publish exclusively after validation and credential revocation.
