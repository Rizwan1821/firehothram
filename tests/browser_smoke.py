"""Live browser + agent exercise. Requires Playwright and installed Chromium.
Run directly from the repository root with --output pointing outside live data.
"""
import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

from playwright.sync_api import sync_playwright, expect
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(url):
    for _ in range(100):
        try:
            with urlopen(url, timeout=1):
                return
        except HTTPError as exc:
            if exc.code == 404: return
        except OSError:
            pass
        time.sleep(.05)
    raise RuntimeError("Listener did not become ready")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--output", type=Path, required=True)
    a.add_argument("--chromium", default=shutil.which("chromium"))
    args = a.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        tmp = Path(tmp)
        password = secrets.token_urlsafe(26)
        bind = port()
        base = f"http://127.0.0.1:{bind}"
        env = {
            **os.environ, "FH_PORT": str(bind),
            "FH_SECRET": secrets.token_hex(48),
            "FH_PASSWORD_HASH": generate_password_hash(password),
            "FH_DB": str(tmp / "fixture.sqlite3"),
            "FH_ENV_FILE": str(tmp / "no-env"),
            "FH_HTTPS": "0",
            "FH_HOSTS": "127.0.0.1,localhost"
        }

        def launch(argv, environment):
            proc = subprocess.Popen([sys.executable, *argv],
                                    env=environment,
                                    cwd=ROOT,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)

            def stop():
                proc.terminate()
                proc.wait(timeout=10)

            stack.callback(stop)
            return proc

        launch(["run_local.py"], env)
        # Configurable loopback port for the isolated fixture.
        dp = port()
        dec = launch([
            "-c",
            "from waitress import serve;from decoy import application;serve(application,host='127.0.0.1',port="
            + str(dp) + ")"
        ], {
            **os.environ, "FH_COLLECTOR": base
        })
        wait_for(base)
        wait_for(f"http://127.0.0.1:{dp}/")
        assert dec.poll() is None
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=args.chromium)
            page = browser.new_page(viewport={
                "width": 1440,
                "height": 900
            },
                                    color_scheme="dark",
                                    timezone_id="UTC",
                                    locale="en-GB")
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(base)
            page.screenshot(path=args.output / "sign-in.png")
            page.get_by_label("Password", exact=True).fill(password)
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.get_by_role("heading", name="Command centre")).to_be_visible()
            checks.append("Browser sign-in and AGNI rendering")

            def nav(key):
                page.locator(f'[data-page="{key}"]').click()
                expect(page.locator("#module")).to_have_text(key.upper())

            def api(path, data=None):
                return page.evaluate(
                    """async ([p,data]) => {
                 const opts=data==null?{}:{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':document.querySelector('meta[name=csrf]').content},body:JSON.stringify(data)};
                 const r=await fetch(p,opts);if(!r.ok)throw Error(String(r.status));return r.json();
                }""", [path, data])

            nav("ember")
            for name in ["Archive index", "Vendor handover", "Retired invoices"]:
                page.get_by_label("Decoy name").fill(name)
                page.get_by_role("button", name="Create decoy").click()
                expect(page.get_by_text(name, exact=True)).to_be_visible()
            traps = api("/api/overview")["traps"]
            for t in traps[:2]:
                try:
                    urlopen(f"http://127.0.0.1:{dp}/trap/" + t["id"]).read()
                except HTTPError as exc:
                    assert exc.code == 404
            assert api("/api/overview")["counts"]["events"] == 2
            checks.append("Browser decoy creation and isolated HTTP 404 ingestion")
            page.screenshot(path=args.output / "decoys.png")
            nav("spark")
            page.get_by_label("Client name").fill("Records workstation")
            page.get_by_role("button", name="Issue token").click()
            token = page.locator(".notice pre").text_content()
            page.get_by_role("button", name="Dismiss").click()
            watch = tmp / "watch"
            watch.mkdir()

            def poll():
                subprocess.run([
                    sys.executable, "agent/monitor.py",
                    str(watch), "--state",
                    str(tmp / "sensor.sqlite3"), "--url", base, "--once"
                ],
                               env={
                                   **os.environ, "FH_AGENT_TOKEN": token
                               },
                               cwd=ROOT,
                               check=True,
                               capture_output=True)

            poll()
            assert api("/api/overview")["clients"][0]["health"] == "reporting"
            page.get_by_role("button", name="Refresh", exact=True).click()
            expect(page.get_by_text("0 queued", exact=False)).to_be_visible()
            checks.append("Idle sensor reports a heartbeat and queue depth in SPARK")
            a_file = watch / "quarterly-ledger.txt"
            a_file.write_text("exercise")
            poll()
            a_file.write_text("exercise revision")
            poll()
            a_file.unlink()
            poll()
            assert api("/api/overview")["counts"]["events"] == 5
            checks.append(
                "Actual sensor process baselines, creates, modifies and removes a fixture over HTTP")
            page.get_by_role("button", name="Refresh", exact=True).click()
            expect(page.get_by_text("file_removed", exact=True)).to_be_visible()
            page.get_by_label("Severity", exact=True).select_option("high")
            expect(page.get_by_text("file_changed", exact=True)).to_have_count(0)
            page.get_by_role("button", name="Review", exact=True).first.click()
            expect(page.get_by_text("Reviewed", exact=True).first).to_be_visible()
            page.screenshot(path=args.output / "events.png")
            checks.append("Severity filter and event acknowledgment")
            nav("flare")
            page.locator(".rule input[type=number]").first.fill("4")
            page.get_by_role("button", name="Save rule").first.click()
            expect(page.get_by_role("status")).to_have_text("Rule saved.")
            page.screenshot(path=args.output / "rules.png")
            checks.append("Detection-rule configuration through the browser")
            nav("firebreak")
            page.get_by_role("button", name="Inspect").first.click()
            page.get_by_label("Decision note").fill(
                "Matched the authorized records workstation exercise.")
            page.get_by_label("Status", exact=True).select_option("investigating")
            page.get_by_role("button", name="Save decision").click()
            expect(page.get_by_text("Matched the authorized", exact=False)).to_be_visible()
            page.get_by_role("button", name="Capture evidence").click()
            expect(page.get_by_role("status")).to_contain_text("Captured evidence")
            page.screenshot(path=args.output / "incident.png")
            page.get_by_label("Containment reason").fill(
                "Exercise complete. Retiring the sensor credential.")
            page.once("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name="Revoke linked sensor").click()
            expect(page.get_by_text("revoked sensor", exact=True)).to_be_visible()
            checks.append("Case decision, snapshot and confirmed scoped sensor revocation")
            nav("ash")
            with page.expect_download() as download:
                page.get_by_role("link", name="Download", exact=True).click()
            exported = tmp / "export.json"
            download.value.save_as(exported)
            subprocess.run([sys.executable, "manage.py", "verify-evidence",
                            str(exported)],
                           cwd=ROOT,
                           env=env,
                           check=True,
                           capture_output=True)
            page.screenshot(path=args.output / "vault.png")
            checks.append("Browser snapshot download and offline signature verification")
            nav("phoenix")
            expect(page.get_by_text("Stage a recovery", exact=True)).to_be_visible()
            # The CLI uses the same credentials and live database as this browser fixture.
            key = str(tmp / "offline.agekey")
            recipient = subprocess.check_output([sys.executable, "manage.py", "backup-keygen", key],
                                                cwd=ROOT, text=True).strip()
            for cmd in (["backup", str(tmp / "bundle"), "--recipient", recipient], ["verify-backup",
                                                          str(tmp / "bundle")],
                        ["restore", str(tmp / "bundle"),
                         str(tmp / "recovered.sqlite3"), "--identity", key]):
                subprocess.run([sys.executable, "manage.py", *cmd],
                               cwd=ROOT,
                               env=env,
                               check=True,
                               capture_output=True)
            checks.append("PHOENIX encrypted live backup, signed verification and offline-key restore CLI")
            nav("agni")
            page.get_by_label("Appearance").select_option("dark")
            page.screenshot(path=args.output / "command-dark.png")
            page.get_by_label("Appearance").select_option("light")
            expect(page.locator("html")).to_have_class("light")
            page.screenshot(path=args.output / "command-light.png")
            page.get_by_label("Appearance").select_option("system")
            page.emulate_media(color_scheme="light")
            expect(page.locator("html")).to_have_class("light")
            page.emulate_media(color_scheme="dark")
            expect(page.locator("html")).not_to_have_class("light")
            page.set_viewport_size({"width": 390, "height": 844})
            page.screenshot(path=args.output / "mobile.png", full_page=True)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            checks.append("Dark, light, live system-mode switch and 390px layout without page overflow")
            nav("chinnu")
            expect(page.get_by_text("Silent by nature. Powerful by purpose.", exact=True)).to_be_visible()
            queue = api("/api/chinnu")["cases"]
            changed = next(case for case in queue if case["rule"] == "file")
            removed = next(case for case in queue if case["rule"] == "missing")
            page.get_by_role("button", name=f"Assess #{changed['id']}", exact=True).click()
            page.get_by_role("button", name=f"Inspect related #{removed['id']}", exact=True).click()
            expect(page.get_by_role("heading", name=f"Investigation / #{removed['id']}", exact=True)).to_be_visible()
            page.get_by_role("button", name="Open case in FIREBREAK").click()
            expect(page.get_by_role("heading", name=f"#{removed['id']} / {removed['title']}")).to_be_visible()
            nav("chinnu")
            decoy_case = next(case for case in queue if case["rule"] == "decoy")
            page.get_by_role("button", name=f"Assess #{decoy_case['id']}", exact=True).click()
            page.get_by_label("Approval reason").fill("Preserve the training placement before handover.")
            page.once("dialog", lambda dialog: dialog.dismiss())
            page.get_by_role("button", name="Approve response").click()
            assert all(e["case_id"] != decoy_case["id"] for e in api("/api/overview")["evidence"])
            page.once("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name="Approve response").click()
            expect(page.get_by_role("status")).to_contain_text("Approval recorded")
            expect(page.get_by_role("link", name="Download ASH evidence", exact=False)).to_be_visible()
            expect(page.get_by_role("heading", name=f"Investigation / #{decoy_case['id']}")).to_be_focused()
            page.screenshot(path=args.output / "chinnu-response.png", full_page=True)
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            checks.append("CHINNU mobile queue, related-case navigation, cancellation, approval and signed evidence")
            log_sensor = api("/api/clients", {"name": "Synthetic authentication export", "scope": "ingest"})
            timestamp = int(time.time())
            records = [dict(record_id=f"synthetic-{i}", observed_at=timestamp - delay,
                            event_type="authentication.failure") for i, delay in enumerate((4, 3, 2, 3600))]
            export = tmp / "auth.jsonl"
            export.write_text("\n".join(json.dumps(r) for r in [*records, records[0]]), encoding="utf-8")
            result = subprocess.check_output([sys.executable, "-m", "agent.authlog", "structured", str(export),
                                              "--url", base], cwd=ROOT, text=True,
                                             env={**env, "FH_AGENT_TOKEN": log_sensor["token"]})
            assert json.loads(result) == dict(accepted=4, duplicates=1, skipped=0)
            page.locator("#refresh").click()
            auth_case = next(k for k in api("/api/chinnu")["cases"] if k["rule"] == "host_auth")
            page.get_by_role("button", name=f"Assess #{auth_case['id']}", exact=True).click()
            expect(page.get_by_text("T1110", exact=False)).to_be_visible()
            signal_count = api("/api/overview")["counts"]["events"]
            assert signal_count == 9 and auth_case["hits"] == 3
            checks.append("Structured CLI import, duplicate acknowledgement, historical separation and ATT&CK reference")
            page.get_by_role("button", name="Sign out").click()
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
            assert not errors, errors
            checks.append("Browser logout and clean page-error log")
            print(json.dumps({"browser": browser.version, "signals": signal_count, "checks": checks}, indent=2))
            browser.close()


if __name__ == "__main__": main()
