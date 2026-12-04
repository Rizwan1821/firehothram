import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from agent.authlog import import_rows, normalized, send, MAX_LINE


class LogAdapters(unittest.TestCase):
    def test_native_exports_reduce_to_stable_minimum_fields(self):
        windows = dict(Id=4625, LogName="Security", ProviderName="Microsoft-Windows-Security-Auditing",
                       RecordId=445, ObservedAt="2026-01-01T01:00:00+01:00", TargetUserName="synthetic")
        ssh = {"_COMM": "sshd-session", "MESSAGE": "Failed password for demo from 192.0.2.8 port 1024 ssh2",
               "__CURSOR": "synthetic-journal-cursor", "__REALTIME_TIMESTAMP": "1767225600000000"}
        for source, row in (("windows-security", windows), ("linux-sshd", ssh)):
            event = normalized(source, row)
            self.assertEqual(set(event), {"source", "observed_at", "event_id"})
            self.assertEqual(event["observed_at"], 1767225600)
            self.assertEqual(len(event["event_id"]), 64)
            self.assertEqual(event, normalized(source, row))
        self.assertNotEqual(normalized("windows-security", windows),
                            normalized("windows-security", {**windows, "RecordId": 446}))
        self.assertIsNone(normalized("windows-security", {**windows, "Id": 4624}))
        self.assertIsNone(normalized("linux-sshd", {**ssh, "_COMM": "other"}))
        self.assertIsNone(normalized("linux-sshd", {**ssh, "MESSAGE": "Accepted publickey for demo"}))
        with self.assertRaises(ValueError):
            normalized("windows-security", {**windows, "ObservedAt": "2026-01-01"})
        with self.assertRaises(ValueError):
            normalized("linux-sshd", {**ssh, "__CURSOR": ""})

    def test_stream_resume_malformed_input_and_skips(self):
        record = dict(event_type="authentication.failure", observed_at=100, record_id="test-1")
        stream = io.BytesIO(b"\xef\xbb\xbf{}\n" + json.dumps(record).encode() + b"\n{}\n")
        seen = []
        def collect(event):
            seen.append(event)
            return "accepted"
        counts = import_rows(stream, "structured", 2, collect)
        self.assertEqual(counts, dict(accepted=1, duplicates=0, skipped=1))
        self.assertEqual(len(seen), 1)
        stream.seek(0)
        self.assertEqual(import_rows(stream, "structured", 1, lambda _: "duplicates")["duplicates"], 1)
        for bad in (b"\xff", b"{", b"[]", b'{"event_type":"authentication.failure"}', b"a" * (MAX_LINE + 1)):
            with self.assertRaisesRegex(ValueError, "(?i)line 1"):
                import_rows(io.BytesIO(bad), "structured", 1, collect)
        with self.assertRaisesRegex(ValueError, "beyond"):
            import_rows(io.BytesIO(b"{}"), "structured", 3, collect)
        def offline(_):
            raise OSError("offline")

        with self.assertRaisesRegex(ValueError, "start-line 1"):
            import_rows(io.BytesIO(json.dumps(record).encode()), "structured", 1,
                        offline)

    def test_bounded_rate_retry_and_acknowledgement(self):
        toomany = HTTPError("http://localhost", 429, "limit", {"Retry-After": "7"}, None)
        response = io.BytesIO(b'{"duplicate":true}')
        response.status = 200
        with patch("agent.authlog.post", side_effect=[toomany, response]), patch("agent.authlog.time.sleep") as sleep:
            self.assertEqual(send(None, "", "", {}), "duplicates")
            sleep.assert_called_once_with(7)
        response = io.BytesIO(b'{"ok":true}')
        response.status = 200
        with patch("agent.authlog.post", return_value=response), self.assertRaises(ValueError):
            send(None, "", "", {})
