# FireHothram — Ember Trap

<img src="static/logo.webp" width="80" alt="Approved FireHothram flame logo">

**Detect. Contain. Protect.** A RIZ operator console for authorized defensive deception, file-change monitoring and incident response. One Flask application, an SQLite database, a restricted decoy listener and a Python polling agent. The console starts with an empty inventory and real counters.

| Module | Operator workflow |
| --- | --- |
| CHINNU | Prioritize active incidents, investigate related file signals and approve scoped responses. |
| AGNI | Read system totals, inspect the latest signals and switch appearance. |
| SPARK | Review events, register sensors and issue dedicated event-feed credentials. |
| EMBER | Place opaque decoy links inside approved resources and retire them. |
| FLARE | Tune six event rules, including repeated authentication failures on an enrolled host. |
| FIREBREAK | Record investigation decisions, disable the linked decoy or revoke the linked sensor. |
| ASH | Capture a case, verify and export its signed snapshot, or download the operational JSON report. |
| PHOENIX | Back up a running database, verify the bundle and restore to a new file. |

## CHINNU — Cyber Hazard Intelligence, Notification & Neutralization Unit

*Silent by nature. Powerful by purpose.*

![CHINNU after an administrator approved a signed evidence capture in the controlled local fixture](docs/images/chinnu-response.png)

Open **CHINNU → Intelligence desk** in the console. Each alert explains its priority and shows the retained event count, related cases and the next investigation step. For example, a change and removal reported by the same sensor for the same file can surface together. Open FIREBREAK for the timeline or download the signed ASH snapshot.

All operator roles can review the queue. An administrator can approve evidence capture or, for a repeatedly visited decoy with a snapshot, retire its link after confirming the placement is no longer needed. Approval requires a reason and is recorded in the case journal. Assessments run when the desk opens or refreshes. Notifications stay in the console.

**Powered by CHINNU. Protected by FireHothram.**

## Run on Windows or Linux

Use Python 3.11+ with SQLite and a current browser. For a new installation, get the `riz` branch that matches this guide.

```sh
git clone --branch riz --single-branch https://github.com/Rizwan1821/firehothram.git
cd firehothram
```

Without Git, [download the riz source ZIP](https://github.com/Rizwan1821/firehothram/archive/refs/heads/riz.zip), extract it and open a terminal in the directory containing `setup_local.py`. Choose the commands for your platform below.

If you downloaded [v0.3.0-beta.1](https://github.com/Rizwan1821/firehothram/tree/v0.3.0-beta.1), use the README in that archive. That version predates `verify-audit`. To check a checkout before touching a database, run `python manage.py verify-audit --help` with the project's Python. The current command lists `--expect-head`.

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_local.py
.\.venv\Scripts\python.exe run_local.py
```

**Linux / Parrot OS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python setup_local.py
.venv/bin/python run_local.py
```

Run `setup_local.py` only once in a fresh directory. Choose a password of 14–128 characters and enter it twice. If `.env` already exists, setup refuses to overwrite it. Keep that file for subsequent starts.

Open **http://127.0.0.1:8000**. Sign in as `admin` with the password you chose. A subsequent launch needs only the last command or the matching script in `deploy/`. Local configuration lives in `.env`. Restrict the directory and its files to the service account, especially on Windows where POSIX creation modes do not set an NTFS ACL.

Create a decoy in EMBER, open its path once and refresh AGNI. The 404 is intentional. In FIREBREAK inspect the resulting case, add a decision note and capture evidence. ASH downloads a JSON envelope that the host can verify with `python manage.py verify-evidence evidence-1.json`.

## Existing alpha installations

Stop the old process and preserve the complete database and its SQLite sidecars plus the original secret file. Use the same `FH_DB` and `FH_SECRET` for the new process. Startup creates additional tables and seeds the existing admin password hash once. Legacy events keep their identifiers, digests and review state. New authentication requires a fresh login. Use `manage.py password admin` for subsequent password changes. Never launch two versions against the same live database.

### Verify administrative history

After the upgrade, run `python manage.py verify-audit` to verify the chain and print its entry count and head. An empty history has a null head. After a change, record the head in a separately controlled case log. Later, run `python manage.py verify-audit --expect-head SAVED_HEAD`. A successful check confirms that the entire chain verifies and includes the saved checkpoint, even if newer actions have been appended.

The new table starts with the first recorded administrative action after upgrade. Existing incident journals and evidence snapshots retain their original format. Back up the database before upgrading and keep the original secret for verification. After a restore, use the checkpoint recorded at the time of that backup.

## Operate

Use the virtual environment's Python wherever a command says `python`.

```sh
python manage.py add-user triage analyst
python manage.py enroll-mfa triage
python manage.py backup backups/shift-01 --recipient YOUR_PUBLIC_AGE_RECIPIENT
python manage.py verify-backup backups/shift-01
python manage.py restore backups/shift-01 recovered.sqlite3 --identity /private/recovery.agekey
```

On a trusted recovery machine run `python manage.py backup-keygen /private/recovery.agekey` once in the installed project. Use a private directory with owner-only permissions. The command writes the private identity there and prints only the public recipient. Transfer that recipient to the console. Keep a protected copy of the identity and the original signing secret separately from the bundle. Loss of either prevents the supported recovery procedure.

Create the parent `backups` directory first. The backup child and the restored filename must be unused. **Upgrade scheduled jobs** by configuring `FH_BACKUP_RECIPIENT` or passing `--recipient`. The backup CLI stops if neither is present. Legacy signed, unencrypted export requires `--plaintext` and an unset recipient. Verification checks the signature and digest. A staged restore decrypts encrypted bundles, checks the database, clears browser sessions and revokes machine clients. Reconcile account credentials and factor enrollment with changes made after the backup.

For agents, issue an **ingest** token in SPARK. Set the private environment variable `FH_AGENT_TOKEN` on the authorized host. Point the command at a dedicated, non-recursive watch directory with a state file outside it.

```sh
python agent/monitor.py ./watch --state ./sensor-state.sqlite3 --url http://127.0.0.1:8000
```

SPARK shows each sensor's last heartbeat, local queue depth and whether its latest scan and delivery succeeded. A quiet, regularly reporting sensor stays visible. After three missed intervals its status becomes overdue. Older agents remain compatible and show **unreported** until upgraded.

Import Windows Security, Linux OpenSSH journal or structured JSON Lines exports with a separate ingest client per host. Authentication failures retain their reported observation time. Delayed exports stay available for investigation without opening fresh incidents. [Host log formats and commands](docs/AUTH_LOGS.md)

For integrations, issue a **feed** token and poll `GET /api/feed?after=0` with `Authorization: Bearer TOKEN`. Persist the returned `next` cursor after local processing. Use an SSH tunnel or authenticated HTTPS transport for remote work. The console never needs a destination URL or external service credentials to deliver this feed.

## Deployment and tests

See [deployment](docs/DEPLOYMENT.md), [architecture and API](docs/ARCHITECTURE.md) and [security boundaries](SECURITY.md). Native startup uses Waitress on loopback. The optional public listener exposes a restricted decoy surface. Keep the console private.

```sh
python -m unittest discover -s tests -v
node --check static/app.js
```

The optional live exercise runs a throwaway console, listener and sensor. Install Playwright for Python in a test environment, then run `python tests/browser_smoke.py --chromium /path/to/chromium --output ../exercise-captures`. Supply a real Chromium executable and keep captured training data separate from live evidence.

## Field guide and verification

- [Engineering field guide, PDF](docs/FireHothram-Field-Guide.pdf)
- [Editable field guide, DOCX](docs/FireHothram-Field-Guide.docx)
- [Verification report](docs/VERIFICATION.md) and [printable PDF](docs/FireHothram-Verification.pdf)
- [Source walkthrough and maintenance exercises](LEARNING.md)
