# Import host authentication failures

Register an ingest client in SPARK for each authorized host. Set its secret in the local `FH_AGENT_TOKEN` environment variable. Use the same client for retries. The importer reads one UTF-8 JSON object per line and sends only the adapter name, observation time in seconds and an opaque record identifier. Export files can still contain names, addresses and messages. Keep them in the owner's protected workspace.

## Windows Security log

On the enrolled host, export a recent interval using PowerShell with permission to read Security events.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-5)} -Oldest |
  ForEach-Object {
    [ordered]@{Id=$_.Id; LogName=$_.LogName; ProviderName=$_.ProviderName; RecordId=$_.RecordId; ObservedAt=$_.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
  } | Set-Content -Encoding utf8 failures.jsonl
python -m agent.authlog windows-security failures.jsonl
```

The Windows adapter accepts Security Auditing event 4625, a failed logon. It checks the provider, channel, record number and offset-aware time. It consumes an export produced on the host. Raw EVTX files require conversion first. [Microsoft event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)

## Linux OpenSSH journal

```sh
journalctl --since '5 minutes ago' -o json --no-pager _COMM=sshd _COMM=sshd-session _COMM=sshd-auth > ssh.jsonl
python -m agent.authlog linux-sshd ssh.jsonl --url https://console.example.org
```

The adapter inspects journal fields for the process name, cursor and realtime timestamp. It recognizes OpenSSH's English failed password, public key and keyboard-interactive messages with source and port. Other messages are skipped. A journal export with different process names or message formats needs a separate adapter test. The importer never sends the SSH message.

## Structured JSON Lines

An authorized exporter may emit this schema. The example is synthetic.

```json
{"event_type":"authentication.failure","record_id":"synthetic-001","observed_at":1767225600}
```

Run `python -m agent.authlog structured observations.jsonl`. Use a stable source-record ID and UTC Unix seconds. The importer reports accepted, duplicate and skipped counts. Each line is capped at 64 KiB including its line ending. Malformed matching records stop the import with a line number. Correct the record and resume using `--start-line N` on the same ordered file. Completed receipts are deduplicated for 24 hours per sensor. Reimporting the entire file later can produce duplicates. Keep the original export if you need exact observation precision or identity-level investigation.

## FLARE and CHINNU

FLARE groups recent failures by sensor and adapter. The default threshold is three receipts within five minutes. An existing active case can receive another matching receipt for 30 minutes after its last match. This is receipt-time correlation across a host's accounts. Older observations become historical events outside live detection. The server rejects timestamps more than 60 seconds in the future. Each event exposes observation time separately from receipt time. A host clock or exporter can be wrong.

CHINNU includes T1110 as an investigation reference for authentication cases. Repeated failures can also come from stale service credentials or legitimate operators. Check the original log before attributing intent. The case supports evidence capture. [MITRE ATT&CK detection strategy DET0463](https://attack.mitre.org/detectionstrategies/DET0463/)

For a repeatable synthetic workload, run `python -m benchmarks.auth_ingest --events 1200` from the project root. It creates disposable identities through the operator API, runs each adapter and submits each result through the authenticated Flask test client. It measures adapter, application and SQLite time, including individual commits. Network transport, TLS, operator setup and concurrency are outside this benchmark.
