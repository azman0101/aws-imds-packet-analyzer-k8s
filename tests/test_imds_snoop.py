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
V1_REQUEST = b"GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"
V2_REQUEST = b"GET / HTTP/1.1\r\nX-aws-ec2-metadata-token: synthetic-secret\r\n\r\n"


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
        return self.capture_event(pkt)[0]

    def setUp(self):
        imds_snoop.token_states.clear()
        imds_snoop.v2_usages.clear()

    def capture_event(self, pkt, **fields):
        """Return the log records and everything printed on stdout."""
        event = types.SimpleNamespace(
            pid=[1, 2, 3, 4],
            comm=b"cu\xffrl",
            parent_comm=b"bash",
            gparent_comm=b"sshd",
            ggparent_comm=b"systemd",
            pkt=pkt,
            pkt_size=len(pkt),
            contains_payload=1,
            netns=42,
            start_time=imds_snoop.START_TIME + 1,
            cgroup=b"cri-containerd-" + b"0123456789abcdef" * 4 + b".scope",
        )
        event.__dict__.update(fields)
        table = mock.Mock()
        table.event.return_value = event
        logger = logging.getLogger("test")
        with mock.patch.object(imds_snoop, "b", {"imds_events": table}, create=True), \
                mock.patch.object(imds_snoop, "logger", logger), \
                contextlib.redirect_stdout(io.StringIO()) as stdout, \
                self.assertLogs(logger, "DEBUG") as logs:
            imds_snoop.print_imds_event(0, None, 0)
        return logs.records, stdout.getvalue()

    def test_v1_with_invalid_utf8_is_reported(self):
        records = self.run_event(b"GET /latest/\xff HTTP/1.1\r\nHost: 169.254.169.254\r\n")
        self.assertEqual([r.levelname for r in records], ["WARNING"])

    def test_v2_is_debug_only(self):
        records = self.run_event(b"GET / HTTP/1.1\r\nX-aws-ec2-metadata-token: secret\r\n")
        self.assertEqual([r.levelname for r in records], ["DEBUG"])
        self.assertNotIn("secret", records[0].getMessage())

    def context(self, pkt, **fields):
        return self.capture_event(pkt, **fields)[0][0].getMessage().split(" context: ")[1].split(" req details: ")[0]

    def test_context_network_and_container(self):
        with mock.patch.object(imds_snoop, "HOST_NETNS", 42):
            self.assertEqual(self.context(V1_REQUEST), "network=host token=none container=0123456789ab")
            self.assertEqual(self.context(V1_REQUEST, netns=43, cgroup=b"sshd.service"), "network=pod token=none container=none")
        with mock.patch.object(imds_snoop, "HOST_NETNS", None):
            self.assertIn("network=unknown", self.context(V1_REQUEST))

    def test_context_token(self):
        put = b"PUT /latest/api/token HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\n\r\n"
        self.assertIn("token=none", self.context(V1_REQUEST))
        self.assertIn("token=unknown", self.context(V1_REQUEST, start_time=imds_snoop.START_TIME - 1))
        self.context(put)
        self.assertIn("token=requested", self.context(V1_REQUEST))
        # same PID, another process
        self.assertIn("token=none", self.context(V1_REQUEST, start_time=imds_snoop.START_TIME + 2))
        self.context(V2_REQUEST)
        self.context(put)
        self.assertIn("token=used", self.context(V1_REQUEST))

    def test_v2_usage(self):
        def levels(*args, **fields):
            return [r.levelname for r in self.capture_event(*args, **fields)[0]]

        self.assertEqual(levels(V2_REQUEST), ["DEBUG"])
        with mock.patch.object(imds_snoop, "LOG_V2_USAGE", True):
            request = V2_REQUEST.replace(b"GET / ", b"GET /latest/x?q=synthetic-secret ").replace(
                b"\r\n\r\n", b"\r\nAuthorization: synthetic-secret\r\nUser-Agent: sdk/1\r\n\r\n")
            records, stdout = self.capture_event(request)
            self.assertEqual([r.levelname for r in records], ["INFO", "DEBUG"])
            message = records[0].getMessage()
            self.assertTrue(message.endswith(" usage: get /latest/x http/1.1, user-agent: sdk/1"), message)
            self.assertIn("token=used", message)
            self.assertNotIn("synthetic-secret", message + stdout)
            # once per hour, for each container and path
            self.assertEqual(levels(request), ["DEBUG"])
            self.assertEqual(levels(request, cgroup=b"f" * 64), ["INFO", "DEBUG"])
            self.assertEqual(levels(V2_REQUEST), ["INFO", "DEBUG"])
            with mock.patch.object(imds_snoop.time, "monotonic", return_value=imds_snoop.time.monotonic() + 3601):
                self.assertEqual(levels(request), ["INFO", "DEBUG"])
            self.assertEqual(levels(V1_REQUEST), ["WARNING"])

    def test_token_states_are_bounded(self):
        with mock.patch.object(imds_snoop, "MAX_TOKEN_STATES", 2):
            for pid in range(5):
                self.capture_event(V2_REQUEST, pid=[pid, 0, 0, 0])
        self.assertEqual([pid for pid, _ in imds_snoop.token_states], [3, 4])

    def test_command_lines_are_not_collected_by_default(self):
        cmdline = "curl\0-H\0Authorization: Bearer synthetic-secret\0--password=synthetic-secret\0"
        for pkt in (V1_REQUEST, V2_REQUEST):
            with self.subTest(pkt=pkt), \
                    mock.patch("builtins.open", mock.mock_open(read_data=cmdline)) as opened:
                records, stdout = self.capture_event(pkt)
                opened.assert_not_called()
                output = stdout + "".join(r.getMessage() for r in records)
                self.assertNotIn("synthetic-secret", output)
                self.assertNotIn("argv", output)
                for process in ("(pid:2:bash)", "(pid:3:sshd)", "(pid:4:systemd)"):
                    self.assertIn(process, records[0].getMessage())

    def test_command_lines_are_an_opt_in(self):
        with mock.patch.object(imds_snoop, "LOG_ARGV", True), \
                mock.patch("builtins.open", mock.mock_open(read_data="curl\0-v\0")):
            records, _ = self.capture_event(V1_REQUEST)
        self.assertIn("argv:curl -v", records[0].getMessage())


if __name__ == "__main__":
    unittest.main()
