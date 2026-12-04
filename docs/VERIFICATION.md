# Verification record

## Sensor, host-log and recovery milestone, 4 December 2026

Tests ran on synthetic data with Python 3.12.16 and SQLite 3.53.1. At application commit [de667bc](https://github.com/Rizwan1821/firehothram/commit/de667bc176ad4c173d7f1077e41dc1fd4a012560), 38 unittests passed. The combined statement and branch coverage for the API, identity, store, recovery and two agent modules was 90.0%. The headless Chromium 158 exercise completed 13 workflow groups, including sensor health, offline-key restore and host authentication import. The test created nine fixture signals. Use the commands in the root README and the benchmark command in [Host logs](AUTH_LOGS.md) to repeat them.

The serial 1,200-record benchmark used twelve disposable ingest credentials. It recorded 1,080 recent failures and 120 historical observations in 1.331 s (901.6 records/s, median 1.054 ms, p95 1.362 ms). This measures the in-process Flask client and per-event SQLite commits on one Linux host. No network, TLS or concurrent production traffic was measured.

The Linux runtime dependency pins returned no known advisories in pip-audit. Gitleaks found zero history matches. Bandit reported four medium findings and zero high findings. Two medium flags identify the explicit container wildcard bind in the console and decoy launchers. Compose publishes both to loopback. Two flag SQL fragments selected by internal callers in `store.py`; user values use bound parameters. Recheck these assumptions when adding routes or deployment modes.

## Earlier release verification, 2 December 2026

Application and corrected regression fixtures: [dbbd9389](https://github.com/Rizwan1821/firehothram/commit/dbbd9389b9f0ce77153ecbde15b59ecd1705b3af). Upstream baseline: d4d4f27eb3aabda10ae9253a12966b17335b49ce. The following checks used temporary synthetic test data. No third-party target was scanned.

| Verification | Result | Evidence |
| --- | --- | --- |
| Original unmodified flow | 1 test passed before editing | Same test retained as tests/test_app.py |
| Linux local, Python 3.12.16 / SQLite 3.53.1 | 20 tests passed in 3.782 s | [Full output](verification/unittest-linux.txt) |
| Headless Chromium 158.0.8127.0 | Ten workflow groups completed, five real fixture events | [Browser output](verification/browser.json) |
| Ubuntu hosted, Python 3.12.16 | Dependencies installed, 20 tests passed in 3.712 s, JS parsed | [Job](https://github.com/Rizwan1821/firehothram/actions/runs/46815738802/job/143236776414) |
| Windows hosted, Python 3.12.10 | Dependencies installed, 20 tests passed in 9.501 s, JS parsed, PowerShell launcher served login | [Job](https://github.com/Rizwan1821/firehothram/actions/runs/46815738802/job/143236776439) |
| Docker hosted | Built image, Compose up with both listeners, health, console page and decoy management-path denial | [Job](https://github.com/Rizwan1821/firehothram/actions/runs/46815738802/job/143236776170) |
| Local static checks | Shell and JS syntax, Python compile, Compose YAML and service-boundary assertions passed | sh -n, node --check, compileall and configuration inspection |
| Official logo | Approved WebP, earlier ZIP and repository asset have identical bytes | SHA-256 17c4817eff2acd13c353941474edf402d709c0fc33364f468382bb2686a6dec1 |

The first hosted Windows run caught a restored database connection left open by a test. Windows refused fixture deletion. The correction closes the connection explicitly before cleanup. The rerun passed all three jobs. The browser run also exposed an ambiguous filter label, corrected with an explicit accessible name before publication. [First run](https://github.com/Rizwan1821/firehothram/actions/runs/46814918093) · [Corrected run](https://github.com/Rizwan1821/firehothram/actions/runs/46815738802)

## Scope and limitations

The local package-index install was unavailable, so pinned Linux dependencies were built from upstream release source. Both hosted operating systems subsequently performed clean pip installs. Functional checks used the actual Waitress server, separate decoy listener, real file agent and browser downloads. Security regressions exercised role checks, CSRF, session expiry/revocation, TOTP replay, request budgets, concurrent duplicate handling, stale case writes, tampered evidence, corrupt backups and a legacy migration fixture.

Live VPS/systemd deployment, public DNS and certificate issuance, a physical mobile device, high-volume load testing, an independent audit and an exhaustive dependency vulnerability assessment remain unverified. The release provides a Caddy and systemd configuration plus acceptance steps in DEPLOYMENT.md. The tests do not establish production readiness.
