"""A restricted decoy front end. No database, session keys or credentials."""
import argparse
import http.client
import os
import re
from urllib.parse import urlsplit
from waitress import serve


def application(environ, start_response):
    path = environ.get("PATH_INFO", "")
    method = environ.get("REQUEST_METHOD")
    if method in ("GET", "HEAD") and re.fullmatch(r"/trap/[A-Za-z0-9_-]{24}", path):
        origin = urlsplit(os.environ.get("FH_COLLECTOR", "http://127.0.0.1:8000"))
        conn = http.client.HTTPConnection(origin.hostname, origin.port or 80, timeout=2)
        try:
            conn.request("GET", path, headers={"Host": "localhost"})
            conn.getresponse().read(128)
        except (OSError, http.client.HTTPException):
            pass  # A collector outage never exposes its state to the visitor.
        finally:
            conn.close()
    start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8"),
                                     ("Cache-Control", "no-store"),
                                     ("X-Content-Type-Options", "nosniff")])
    return [] if method == "HEAD" else [b"Resource unavailable"]


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--container", action="store_true")
    args = p.parse_args()
    serve(application,
          host="0.0.0.0" if args.container else "127.0.0.1",
          port=8081,
          threads=4,
          channel_timeout=10,
          connection_limit=64,
          max_request_body_size=1024,
          max_request_header_size=8192)
