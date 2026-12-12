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
| POST /api/ingest/auth | Bearer ingest | Accept a 64-character lowercase hex event_id, allowed source and integer observed_at. File and authentication receipts share the per-sensor event budget. |
| POST /api/sensors/heartbeat | Bearer ingest | Accept integer cadence (60–86400 seconds), pending (0–10000), boolean scan_ok and delivery_ok. Return 204. Allow four reports per minute per sensor, independently of event delivery. |
| GET /api/feed?after=N | Bearer feed | Ascending pages up to 100 with next and oldest. |
| POST /api/events/{id}/review | Analyst and CSRF | Mark an event reviewed independently of case state. |
| GET /api/chinnu | Viewer or higher | Read the ranked queue, assessment factors, case links and current recommendations. |
| POST /api/chinnu/cases/{id}/approve | Admin and CSRF | Submit action, case version and reason in the note field. A changed recommendation returns 409. |
| POST /api/rules/{id} | Admin and CSRF | Set enabled and integer threshold 1–20. |
| GET /api/cases/{id} | Viewer | Case, retained linked events and operator journal. |
| POST /api/cases/{id} | Analyst and CSRF | Save status, note and expected version. A stale version returns 409. |
| POST /api/cases/{id}/contain | Admin and CSRF | Note plus version. Disable only the linked decoy or revoke the linked sensor. |
| POST /api/cases/{id}/evidence | Analyst and CSRF | Verify available event digests and capture the current case. |
| GET /api/evidence/{id} | Viewer | Recheck the HMAC and return the stored envelope or 409. |

## Detection and retention

A decoy groups by opaque ID, failed sign-ins by keyed source pseudonym, and sensor changes by client ID plus basename. When an enabled rule reaches its threshold across unassigned events of the same kind and asset within five minutes, the app opens a case and links the contributing events. An active case receives later matching events while the preceding case hit is at most 30 minutes old. A closed case is never silently reopened. Disabling a rule affects future evaluations. It does not remove retained events.

A single transaction covers receipt deduplication, event insert, classification, case creation or update and retention. A retry with the same sensor nonce is suppressed for 24 hours. Agents retain up to 10,000 pending changes locally. Device time is not trusted for event ordering. The server records receipt time. New events beyond the retained 10,000 roll out while sealed snapshots survive.

SPARK keeps one heartbeat per ingest client, visible to administrators. A regular agent reports its latest poll after at least 60 seconds, rounded up to a whole poll interval. The server marks a report overdue after three declared intervals. A failed scan or delivery marks the latest report degraded. An older agent that only sends file changes stays unreported. For scheduled single polls, set `--interval` to the scheduler interval so the deadline matches the schedule. Only the queue count and two outcome flags leave the agent in a heartbeat. A compromised sensor can misstate them. Heartbeats never open cases or consume event retention.

## CHINNU coordination

CHINNU projects the 100 most recently active, non-closed FLARE cases into an investigation queue. Its read transaction uses indexed lookups for linked event counts, the latest snapshot ID and the decoy state. An extra candidate indicates truncation. Opening the desk makes one API read. Event ingestion, other dashboards and machine feeds incur no assessment pass.

| Priority factor | Points |
| --- | --- |
| FLARE severity | High 50, medium 30, low 10 |
| Last signal received in the past 15 minutes | +10 |
| At least three matched events in the case | +15 |
| A different file rule on the identical sensor ID and basename, with last signals at most 30 minutes apart, within the queue | +20 once |

Scores of 75 and above are urgent, 50–74 elevated and lower scores routine. Ties use last signal time, then case ID, newest first. Related cases retain their individual FLARE identities. The score orders operator attention. Shared timing alone does not establish attribution. The desk provides rule-specific investigation prompts, links to the FIREBREAK journal and verified downloads through ASH.

The server recommends `capture_evidence` for an active case with retained events and no snapshot. An enabled decoy with at least two matched visits and an existing snapshot can qualify for `retire_decoy`. Other observations remain available for manual review. Retirement stops collection on that link. CHINNU never revokes a sensor on the basis of a reported filesystem change.

An approval accepts an action, a version and an operator note. The server rechecks the live case and computes eligibility inside the same write transaction as the response, then calls the existing ASH capture or FIREBREAK containment implementation. Retirement also validates the stored snapshot signature and case identity. The approval and action commit together or roll back together. Three additive SQLite indexes support these reads. The existing tables, API contracts and background process count are preserved.

## Release components

- `app.py`, `identity.py`, `store.py` implement browser and machine contracts.
- `agent/monitor.py` records pending changes in SQLite and restricts network transport.
- `decoy.py` accepts valid decoy paths and emits a generic response to every visitor.
- `recovery.py`, `manage.py` handle recovery and owner-operated accounts.
- `static/`, `templates/` contain the responsive interface and unchanged approved artwork.

### Administrative audit

Under the same write lock as the resource change, `store.audit` reads the latest sequence and MAC and appends a signed record to `admin_audit`. A rollback removes both writes. The independent owner command `manage.py verify-audit` recomputes the chain from sequence 1 in a single ordered read. It can require a separately recorded historical head. PHOENIX snapshots carry the table with the rest of SQLite. See [the audit boundary](../SECURITY.md#administrative-audit-boundary) for scope and trust assumptions.
