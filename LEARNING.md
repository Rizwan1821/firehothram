# Maintaining FireHothram

## Trace an incident from disk to a decision

1. Start at `agent/monitor.py`. A poll compares basename, modification time and size with a local SQLite baseline. The baseline and pending queue change in one transaction. Disconnect a throwaway sensor, modify one file twice across distinct polls, reconnect and inspect what arrives.
2. Follow `app.py:ingest` into `store.py:record`. An ingest-token digest identifies the sensor. The receipt and event share a write transaction. If the server commits and the acknowledgement is lost, the agent retries the same nonce and gets a duplicate acknowledgement. The 24-hour retention boundary matters on long outages.
3. Read `store.py:correlate` alongside `tests/test_operations.py`. A rule first looks for an active case for the same rule and asset. Otherwise it looks back five minutes for enough unassigned events. Inspect `context_asset`, `context_case` and `cases_group` with SQLite's `EXPLAIN QUERY PLAN`. The 10,000-row event ring bounds history. It does not bound the lifetime number of cases.
4. Open CHINNU. `intelligence_queue` reads at most 101 candidates and ranks up to 100. Grouping file cases by asset narrows related-case searches. For k cases, sorting costs O(k log k), while pair comparisons can cost O(k²) if one file dominates the queue. Inspect the returned reasons before adjusting any weights.
5. Trace the approval POST back to `app.py:approve_recommendation`. The server checks the current version and recommendation inside the transaction. It records the operator's note and calls evidence capture or scoped containment. Run the concurrent-approval regression and explain why one snapshot survives.

## Work through a host-log import

Use the synthetic record in [Host authentication logs](docs/AUTH_LOGS.md). In `agent/authlog.py`, compare the source fields with the three transmitted fields. Change a repeated Windows record number's observation time and explain why the identifier changes. Inspect the JSON produced by the authenticated event feed and the case detail. Host observation time appears separately from server receipt time. A delayed record has its own historical kind.

The importer reads a bounded line at a time. For n records of bounded size, the file pass is O(n) and the line buffer is independent of the export length. SQLite writes, rate limits and retries dominate elapsed time. Run `python -m benchmarks.auth_ingest --events 1200` twice before changing a query. Compare p95 as well as throughput.

## Debug by failure boundary

| Symptom | First check | Exercise |
| --- | --- | --- |
| A quiet sensor says overdue | Confirm the server's last heartbeat, declared cadence and scheduler interval. | Pause a disposable agent for three intervals, resume it, then compare event and case counts. |
| Host import returns 403 | Inspect the SPARK credential scope and registration. | Use a feed-only fixture credential for one import and check the database for a receipt. |
| Sign-in works but a browser write returns 403 | Follow the rotated CSRF token in `identity.py` and the current session cookie. | Trace a login and logout in the browser network panel. Keep token values private. |
| A restored sensor can no longer deliver | Inspect `recovery.py:restore`, which revokes machine clients before publishing the destination. | Bring up a recovered fixture, issue a new token and verify the earlier signed evidence. |

## Questions to defend at review

- **Why keep a deduplication table and an event table?** Receipts answer whether the server already committed a submission. Event retention serves operators. They can have different lifetimes.
- **Does a valid event digest identify who changed a file?** It checks the covered fields for changes. The sensor observes metadata and cannot identify the actor. Snapshot signatures depend on the operator's signing secret.
- **Why keep the recovery identity off the collector?** The collector needs only the public recipient to encrypt. Recovery needs the private identity plus the original signing secret. Practice a restore before relying on a backup.
- **What would you implement independently next?** Add a filtered incident timeline that clearly distinguishes observation, receipt and operator action. Write a test for late arrival first. A second exercise is an authenticated audit trail for client issuance and rule edits, with retention and privacy limits.
