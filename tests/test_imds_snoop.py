import contextlib
import io
import logging
import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
# bcc is a system package that needs a matching kernel; it is not used by these tests.
sys.modules.setdefault("bcc", types.SimpleNamespace(BPF=None))

import imds_snoop  # noqa: E402

PREFIX = "IMDSv2 (pid:123:curl argv:curl) Req details: GET /latest/meta-data/ HTTP/1.1, "
TOKEN = "X-aws-ec2-metadata-token: "


class RedactionTest(unittest.TestCase):
    def redact(self, message):
        return imds_snoop.recurseHideToken(message)

    def test_regular_token(self):
        out = self.redact(PREFIX + TOKEN + "AQAEAsecret==, Accept: */*")
        self.assertNotIn("secret", out)
        self.assertIn("**token redacted**, accept: */*", out)

    def test_token_without_padding(self):
        # used to loop forever, which silently stopped the monitoring
        out = self.redact(PREFIX + TOKEN + "secret, Accept: */*")
        self.assertNotIn("secret", out)
        self.assertIn("accept: */*", out)

    def test_token_at_start_of_message(self):
        self.assertEqual(self.redact(TOKEN + "secret=="), "**token redacted**")

    def test_empty_and_multiple_tokens(self):
        out = self.redact(PREFIX + TOKEN + ", " + TOKEN + "secret1, " + TOKEN + "secret2==")
        self.assertNotIn("secret", out)

    def test_ttl_header_is_kept(self):
        out = self.redact("PUT /latest/api/token, X-aws-ec2-metadata-token-ttl-seconds: 60")
        self.assertIn("ttl-seconds: 60", out)


class EventTest(unittest.TestCase):
    def run_event(self, pkt):
        event = types.SimpleNamespace(
            pid=[1, 0, 0, 0],
            comm=b"cu\xffrl",
            parent_comm=b"",
            gparent_comm=b"",
            ggparent_comm=b"",
            pkt=pkt,
            pkt_size=len(pkt),
            contains_payload=1,
        )
        table = mock.Mock()
        table.event.return_value = event
        logger = logging.getLogger("test")
        with mock.patch.object(imds_snoop, "b", {"imds_events": table}, create=True), \
                mock.patch.object(imds_snoop, "logger", logger), \
                contextlib.redirect_stdout(io.StringIO()), \
                self.assertLogs(logger, "DEBUG") as logs:
            imds_snoop.print_imds_event(0, None, 0)
        return logs.records

    def test_v1_with_invalid_utf8_is_reported(self):
        records = self.run_event(b"GET /latest/\xff HTTP/1.1\r\nHost: 169.254.169.254\r\n")
        self.assertEqual([r.levelname for r in records], ["WARNING"])

    def test_v2_is_debug_only(self):
        records = self.run_event(b"GET / HTTP/1.1\r\nX-aws-ec2-metadata-token: secret\r\n")
        self.assertEqual([r.levelname for r in records], ["DEBUG"])
        self.assertNotIn("secret", records[0].getMessage())


if __name__ == "__main__":
    unittest.main()
