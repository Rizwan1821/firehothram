"""Import an authorized host's UTF-8 JSON Lines export using an ingest token."""
import argparse
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib import error, request

from agent.monitor import NoRedirect, endpoint, post

MAX_LINE = 65536
SSHD_FAILURE = re.compile(r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for .+ from \S+ port [0-9]+(?: |$)")


def normalized(source, row):
    if not isinstance(row, dict):
        raise ValueError("expected a JSON object")
    if source == "windows-security":
        if (row.get("ProviderName") != "Microsoft-Windows-Security-Auditing"
                or row.get("LogName") != "Security" or row.get("Id") != 4625):
            return None
        identifier = row.get("RecordId")
        if type(identifier) is not int or identifier < 1:
            raise ValueError("invalid Windows record number")
        date = datetime.fromisoformat(row["ObservedAt"])
        if date.tzinfo is None:
            raise ValueError("Windows timestamp requires an offset")
        stamp = int(date.timestamp())
        # A log reset can reuse a record number. Include the original, normalized observation time.
        identity = [identifier, date.timestamp()]
    elif source == "linux-sshd":
        if row.get("_COMM") not in ("sshd", "sshd-session", "sshd-auth"):
            return None
        message = row.get("MESSAGE")
        if not isinstance(message, str) or not SSHD_FAILURE.match(message):
            return None
        micros = row.get("__REALTIME_TIMESTAMP")
        if not isinstance(micros, str) or not re.fullmatch(r"[0-9]{1,18}", micros):
            raise ValueError("invalid journal time")
        stamp = int(micros) // 1000000
        identity = row.get("__CURSOR")
    else:
        if row.get("event_type") != "authentication.failure":
            return None
        stamp, identity = row.get("observed_at"), row.get("record_id")
    if source != "windows-security" and (not isinstance(identity, str) or not 1 <= len(identity) <= 2048):
        raise ValueError("missing record identifier")
    if type(stamp) is not int or stamp < 0:
        raise ValueError("invalid observation time")
    key = json.dumps([source, identity, stamp], separators=(",", ":")).encode()
    return dict(source=source, observed_at=stamp, event_id=hashlib.sha256(key).hexdigest())


def send(opener, url, token, payload):
    for attempt in range(2):
        try:
            with post(opener, url, token, payload) as response:
                reply = json.loads(response.read(2048))
                if isinstance(reply, dict):
                    if response.status == 201 and type(reply.get("id")) is int:
                        return "accepted"
                    if response.status == 200 and reply.get("duplicate") is True:
                        return "duplicates"
                raise ValueError("invalid acknowledgement")
        except error.HTTPError as exc:
            with exc:
                delay = exc.headers.get("Retry-After", "")
                if (exc.code == 429 and attempt == 0 and re.fullmatch(r"[0-9]{1,2}", delay)
                        and 1 <= int(delay) <= 60):
                    time.sleep(int(delay))
                    continue
                raise ValueError(f"server returned HTTP {exc.code}") from None


def import_rows(stream, source, start_line, deliver):
    counts = dict(accepted=0, duplicates=0, skipped=0)
    number = 0
    while raw := stream.readline(MAX_LINE + 1):
        number += 1
        if len(raw) > MAX_LINE:
            raise ValueError(f"Line {number} exceeds {MAX_LINE} bytes. Split or correct the export.")
        if number < start_line:
            continue
        try:
            row = json.loads(raw.decode("utf-8-sig" if number == 1 else "utf-8"))
            event = normalized(source, row)
        except (ValueError, TypeError, KeyError, RecursionError, OverflowError, OSError):
            raise ValueError(f"Invalid export record at line {number}. Correct it and use --start-line {number}.") from None
        if event is None:
            counts["skipped"] += 1
            continue
        try:
            counts[deliver(event)] += 1
        except (OSError, ValueError) as exc:
            raise ValueError(f"Delivery failed at line {number} ({exc}). Resume with --start-line {number}.") from None
    if start_line > number + 1:
        raise ValueError("Resume line is beyond the end of the export.")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("windows-security", "linux-sshd", "structured"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--start-line", type=int, default=1)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    token = os.getenv("FH_AGENT_TOKEN")
    if not token or args.start_line < 1:
        parser.error("Set FH_AGENT_TOKEN and choose a positive starting line.")
    try:
        url = endpoint(args.url) + "/auth"
        opener = request.build_opener(NoRedirect())
        with args.file.open("rb") as stream:
            counts = import_rows(stream, args.source, args.start_line, lambda event: send(opener, url, token, event))
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
