# Release verification, 2 December 2026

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
