import io
import json
import os
import secrets
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from agent import monitor


class Reply(io.BytesIO):
    def __init__(self, status, body=b""):
        super().__init__(body)
        self.status = status


class SensorDelivery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.watch = self.root / "watch"
        self.watch.mkdir()
        self.state = self.root / "agent.db"

    def test_lost_acknowledgement_keeps_same_nonce_through_restart(self):
        with closing(monitor.open_state(self.state)) as c:
            monitor.scan(self.watch, c)
            (self.watch / "sample").touch()
            monitor.scan(self.watch, c)
            for reply in (Reply(200, b"[]"), Reply(200, b"{}"), Reply(201, b'{"id":true}')):
                with patch("agent.monitor.post", return_value=reply), self.assertRaises(ValueError):
                    monitor.flush(c, "unused", "")
            original = c.execute("SELECT nonce FROM pending").fetchone()[0]
        with closing(monitor.open_state(self.state)) as c:
            with patch("agent.monitor.post", return_value=Reply(200, b'{"duplicate":true}')) as posted:
                monitor.flush(c, "unused", "")
            self.assertEqual(posted.call_args.args[-1]["event_id"], original)
            self.assertEqual(c.execute("SELECT count(*) FROM pending").fetchone()[0], 0)

    def test_health_clock_survives_restart_and_handles_old_console(self):
        with closing(monitor.open_state(self.state)) as c, patch("agent.monitor.time.time", return_value=1000):
            legacy = HTTPError("http://localhost", 404, "", {}, None)
            with patch("agent.monitor.post", side_effect=legacy):
                monitor.report_health(c, "unused", "", 60, True, True)
        with closing(monitor.open_state(self.state)) as c:
            with patch("agent.monitor.time.time", return_value=1020), patch("agent.monitor.post") as mock:
                monitor.report_health(c, "unused", "", 60, True, True)
                mock.assert_not_called()
            with patch("agent.monitor.time.time", return_value=1060), patch("agent.monitor.post", return_value=Reply(204)) as mock:
                monitor.report_health(c, "unused", "", 60, False, True)
                self.assertEqual(mock.call_args.args[-1], dict(cadence=60, pending=0, scan_ok=False, delivery_ok=True))
            with patch("agent.monitor.time.time", return_value=1), patch("agent.monitor.post", return_value=Reply(200)):
                with self.assertRaises(ValueError):
                    monitor.report_health(c, "unused", "", 60, True, True)

    def test_single_poll_and_failed_scan_publish_only_counts(self):
        token = secrets.token_urlsafe(24)
        argv = ["monitor", str(self.watch), "--once", "--state", str(self.state)]
        with (patch("sys.argv", argv), patch.dict(os.environ, FH_AGENT_TOKEN=token),
              patch("os.umask"), patch("agent.monitor.post", return_value=Reply(204)) as mock):
            self.assertEqual(monitor.main(), 0)
            self.assertTrue(mock.call_args.args[-1]["scan_ok"])
        with (patch("sys.argv", argv), patch.dict(os.environ, FH_AGENT_TOKEN=token), patch("os.umask"),
              patch("agent.monitor.scan", side_effect=OSError("fixture")),
              patch("agent.monitor.time.time", return_value=0), patch("sys.stderr", new_callable=io.StringIO),
              patch("agent.monitor.post", return_value=Reply(204)) as mock):
            self.assertEqual(monitor.main(), 1)
            payload = mock.call_args.args[-1]
            self.assertFalse(payload["scan_ok"])
            self.assertNotIn("fixture", json.dumps(payload))
