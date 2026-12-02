#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then
    echo 'Create .venv and install requirements.txt first.' >&2
    exit 1
fi
if [ ! -f .env ] && [ -z "${FH_ENV_FILE:-}" ] && [ -z "${FH_SECRET:-}" ]; then
    .venv/bin/python setup_local.py
fi
exec .venv/bin/python run_local.py
