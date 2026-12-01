"""Generate local secrets without committing them."""
import secrets, getpass
from werkzeug.security import generate_password_hash
from pathlib import Path
p=getpass.getpass("Choose administrator password (minimum 14 characters): ")
if len(p)<14: raise SystemExit("Password too short")
f=Path(".env")
with f.open("x") as out:
    out.write("FH_SECRET="+secrets.token_hex(48)+"\nFH_PASSWORD_HASH="+generate_password_hash(p)+"\n")
try: f.chmod(0o600)
except OSError: pass
print("Created .env. Keep private.")
