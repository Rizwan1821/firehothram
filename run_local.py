"""Bounded WSGI service. Only the container launcher requests a wildcard bind."""
import argparse
import os
from settings import load_env


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--container", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    load_env()
    from app import app
    from waitress import serve
    serve(app,
          host="0.0.0.0" if args.container else "127.0.0.1",
          port=int(os.getenv("FH_PORT", "8000")),
          threads=4,
          channel_timeout=30,
          connection_limit=100,
          max_request_header_size=8192,
          max_request_body_size=16384,
          clear_untrusted_proxy_headers=True)


if __name__ == "__main__":
    main()
