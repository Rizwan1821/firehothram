# FireHothram — Ember Trap

**Detect. Contain. Protect.**

A RIZ defensive cybersecurity project for authorized local monitoring and deception-based security education.

## v0.1.0-alpha — direct repository implementation

Create harmless decoy URLs, record interactions and failed logins, review security events and export JSON evidence with SHA-256 integrity checks. Uses Python, Flask, SQLite and a responsive HTML/CSS/JavaScript interface.

## Quick start

Requires Python 3.11+ and Git.

```sh
git clone https://github.com/Rizwan1821/firehothram.git
cd firehothram
python -m venv .venv
```

Activate the virtual environment: Linux/macOS: `source .venv/bin/activate`; Windows PowerShell: `.\.venv\Scripts\Activate.ps1`.

```sh
python -m pip install -r requirements.txt
python setup_local.py
python run_local.py
```

Open http://127.0.0.1:8000 and enter your chosen password. Create a decoy and open its displayed path on the same localhost origin. The decoy intentionally returns 404. Review the event on the dashboard.

## Tests

```sh
python -m unittest discover -s tests
```

Test code is included; execution has not yet been verified.

## Limitations

This is a separately implemented alpha, not a byte-for-byte upload of the earlier ZIP. The approved raster logo has not been transferred. File-monitoring agent, MFA, server-side session revocation, advanced incident correlation, backup, PDF/DOCX guides and production deployment are pending. Do not expose the development server publicly. No independent security audit has been completed.

See [architecture](docs/ARCHITECTURE.md) and [security scope](SECURITY.md).
