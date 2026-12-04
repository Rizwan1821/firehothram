"""Load the original local key=value file without shell expansion."""
import os
from pathlib import Path

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}


def load_env():
    file = Path(os.getenv("FH_ENV_FILE", ".env"))
    if file.exists():
        for line in file.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                if key in {"FH_SECRET", "FH_PASSWORD_HASH", "FH_HTTPS", "FH_DB", "FH_HOSTS", "FH_PORT",
                           "FH_BACKUP_RECIPIENT"}:
                    os.environ.setdefault(key, value)
    if not os.environ.get("FH_SECRET") or not os.environ.get("FH_PASSWORD_HASH"):
        raise SystemExit(
            "Missing credentials. Run python setup_local.py or supply the service environment.")
