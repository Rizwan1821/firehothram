# Security boundaries

Only monitor directories and decoy placements approved by the asset owner. An event establishes that a registered resource was touched or a sensor reported a change. Link preview services, indexing and ordinary maintenance can produce the same signals.

## Identities and data

Passwords are hashed. New local accounts use Werkzeug scrypt with N=32768, r=8, p=3. Legacy password hashes remain valid. Six-digit TOTP is optional per account and acceptance advances a stored time step. Users enter through an HttpOnly, SameSite=Strict signed cookie carrying a random session identifier. The database holds its digest and a fixed 30-minute expiry. Sign-out and local credential resets revoke stored sessions. Authenticated browser writes and sign-in require a per-session CSRF header. Configure FH_HTTPS=1 only when the operator's browser uses HTTPS. The default trusted Host values are localhost and loopback. Override FH_HOSTS explicitly for any other private endpoint.

Roles are checked on the server. A viewer can read sensitive reports. An analyst can acknowledge signals, write decisions and capture evidence. Administrators can also change rules, issue or revoke machine credentials, create decoys and confirm scoped containment. Local OS access to service secrets is a separate recovery authority. It can reset a password or factor. There is no anonymous account enrollment or web-based reset.

## Evidence and privacy

The event digest covers timestamp, kind, target and severity. The case snapshot HMAC covers the entire serialized snapshot and uses a purpose-derived key. An attacker with the signing secret can produce a new valid signature. The signing key and the database belong to the same trusted operator boundary. The journal and database are mutable by a database administrator. PHOENIX format 2 encrypts the database with a public age X25519 recipient. Format 1 bundles, the live SQLite file (including TOTP seeds), staged restores and exported evidence require protected storage. The host creates a temporary plaintext snapshot beside the live database during encryption. Use disk encryption and an owner-only directory or NTFS ACL on both the live and recovery hosts. Crash cleanup and secure erasure depend on the host.

The top-level sensor reads metadata and sends basenames. It skips nested directories and symbolic links. A filename can still reveal sensitive information. The sensor does not read file contents or detect reads. It can miss changes between polls and cannot establish who changed a file. Keep each state file and credential bound to one watch root and one operator-approved service.

The host-log importer discards raw messages, usernames and addresses before transmission. The authenticated API associates each reported failure with the credential's sensor ID and a bounded adapter label. The host-auth event digest also covers this association and the reported observation time. This detects accidental changes. An operator with database write access can recompute unkeyed event digests. A signed snapshot protects the exported record starting at capture.

## Operational limits

The live event ring holds 10,000 rows. The console lists the newest 200, and activity bins use that sample. Cases, evidence and journals persist independently. Monitor disk space, back up and apply an organizational retention procedure. Rate limits protect selected records and password attempts. They do not provide network denial-of-service protection. A machine token holder can submit false telemetry within its scope. A publicly exposed decoy process uses a fixed private collector route; if collection fails, the visitor still receives a 404 and that signal may be lost. The deployment is single-host and lacks a distributed queue, independent timestamp authority or high-availability failover.

Keep the management interface on loopback or behind a separately controlled private access path. Limit ingress and origin reachability at the host firewall. Use a dedicated host or account, test restoration and review dependencies before deployment. No third-party penetration test or production certification is represented. Report a suspected vulnerability privately to the repository owner without posting credentials or real case data.

## Administrative audit boundary

The console records successful client registration and revocation, decoy creation and deactivation, detection policy edits, containment and CHINNU approvals. Local account creation, password changes and MFA changes identify the actor as `local-owner`. An audit insert and its protected change share a SQLite transaction. The audit uses an HMAC-SHA-256 key derived from `FH_SECRET` with a distinct purpose label. Each entry binds the previous MAC, sequence, timestamp, actor, action, subject and selected parameters.

Actions recorded before the upgrade have no retroactive signature. A database writer can remove a suffix or replace the database with an older copy. A separately stored head detects rollback past that checkpoint. Anyone with the signing secret can forge records. Verification is an explicit operator check. Ordinary case notes, logins and failed requests are outside this chain. Protect the database because account names, client IDs and timestamps remain readable. The audit excludes passwords, OTP seeds, raw client tokens, decoy URLs and free-text decision notes.
