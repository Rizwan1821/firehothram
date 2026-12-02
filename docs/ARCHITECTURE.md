# System architecture and contracts

The original Flask/SQLite API and hash format are retained. The console loads local settings, runs a WSGI server and serializes competing mutations with SQLite BEGIN IMMEDIATE. WAL allows a reader to hold a snapshot while a writer commits. Run the database on a local filesystem. The restricted listener has no browser routes or DB credentials in the supplied service and container configurations.

```mermaid
flowchart TD
    O[Operator] --> C[Private console]
    A[File sensor] --> C
    D[Decoy front end] --> C
    I[Authorized feed reader] --> C
    C --> S[(SQLite)]
    S --> B[Backup bundle]
    C --> E[Sealed case export]
```

| Route | Identity | Contract |
| --- | --- | --- |
| GET /trap/{id} | Public decoy | Neutral 404, enabled and budgeted hits create events. |
| POST /api/login, /api/logout | Browser and CSRF | Login defaults to admin when username is omitted. |
| GET /api/overview, /api/report | Viewer or higher | Bounded live screen or full retained event export with case summaries. |
| POST /api/traps, /api/traps/{id}/disable | Admin and CSRF | Create or retire a decoy. |
| POST /api/clients, /api/clients/{id}/revoke | Admin and CSRF | Issue a secret once, or revoke it. |
| POST /api/ingest | Bearer ingest | Accept event_id, kind and name. Return 201 or duplicate acknowledgment. |
| GET /api/feed?after=N | Bearer feed | Ascending pages up to 100 with next and oldest. |
| POST /api/events/{id}/review | Analyst and CSRF | Mark an event reviewed independently of case state. |
| POST /api/rules/{id} | Admin and CSRF | Set enabled and integer threshold 1–20. |
| GET /api/cases/{id} | Viewer | Case, retained linked events and operator journal. |
| POST /api/cases/{id} | Analyst and CSRF | Save status, note and expected version. A stale version returns 409. |
| POST /api/cases/{id}/contain | Admin and CSRF | Note plus version. Disable only the linked decoy or revoke the linked sensor. |
| POST /api/cases/{id}/evidence | Analyst and CSRF | Verify available event digests and capture the current case. |
| GET /api/evidence/{id} | Viewer | Recheck the HMAC and return the stored envelope or 409. |

## Detection and retention

A decoy groups by opaque ID, failed sign-ins by keyed source pseudonym, and sensor changes by client ID plus basename. When an enabled rule reaches its threshold across unassigned events of the same kind and asset within five minutes, the app opens a case and links the contributing events. An active case receives later matching events while the preceding case hit is at most 30 minutes old. A closed case is never silently reopened. Disabling a rule affects future evaluations. It does not remove retained events.

A single transaction covers receipt deduplication, event insert, classification, case creation or update and retention. A retry with the same sensor nonce is suppressed for 24 hours. Agents retain up to 10,000 pending changes locally. Device time is not trusted for event ordering. The server records receipt time. New events beyond the retained 10,000 roll out while sealed snapshots survive.

## Release components

- `app.py`, `identity.py`, `store.py` implement browser and machine contracts.
- `agent/monitor.py` records pending changes in SQLite and restricts network transport.
- `decoy.py` accepts valid decoy paths and emits a generic response to every visitor.
- `recovery.py`, `manage.py` handle recovery and owner-operated accounts.
- `static/`, `templates/` contain the responsive interface and unchanged approved artwork.
