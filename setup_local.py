"""Initialize a new installation. Existing secrets are never overwritten."""
import getpass
import os
import secrets
from werkzeug.security import generate_password_hash


def password_hash():
    password = getpass.getpass("New password (14–128 characters): ")
    if not 14 <= len(password) <= 128: raise SystemExit("Password length must be 14–128.")
    if getpass.getpass("Repeat password: ") != password: raise SystemExit("Passwords differ.")
    return generate_password_hash(password, method="scrypt:32768:8:3")


if __name__ == "__main__":
    encoded = password_hash()
    fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("FH_SECRET=" + secrets.token_hex(48) + "\nFH_PASSWORD_HASH=" + encoded + "\n")
    print("Created .env. Restrict the file to the operator or service account.")
