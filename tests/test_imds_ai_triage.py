import http.server
import json
import os
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import imds_ai_triage as triage  # noqa: E402

MESSAGES = [{"role": "user", "content": "x"}]
COOLDOWN = (429, b'{"error": {"message": "No deployments available for selected model"}}', {})
REFUSED = (400, b'{"error": {"message": "Invalid model name"}}', {})


def answer(text):
    return 200, json.dumps({"choices": [{"message": {"content": text}}]}).encode(), {}


class FakeLiteLLM(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append((self.server.now[0], body["model"], self.headers["Authorization"]))
        reply = self.server.reply(self.server.now[0], body["model"])
        if reply is None:  # the connection is cut
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        status, content, headers = reply
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *args):
        pass


class RetryTest(unittest.TestCase):
    """The time is simulated: sleeping only moves the clock."""

    def complete(self, reply, models=("performant-model", "basic-model"), **options):
        server = http.server.HTTPServer(("127.0.0.1", 0), FakeLiteLLM)
        server.reply, server.calls, server.now = reply, [], [0.0]
        self.server, self.delays = server, []
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

        def sleep(seconds):
            self.delays.append(seconds)
            server.now[0] += seconds

        client = triage.LiteLLM("http://127.0.0.1:%d" % server.server_port, "key", list(models),
                                clock=lambda: server.now[0], sleep=sleep, **options)
        try:
            with mock.patch.object(triage, "log"):
                return client.complete(MESSAGES)
        finally:
            server.shutdown()
            server.server_close()

    def test_spot_replacement_of_eight_minutes(self):
        errors = [None, (502, b"", {}), (503, b"", {}), COOLDOWN, (404, b"<html>default backend</html>", {}), answer("")]

        def reply(now, model):
            return answer("fixed") if now >= 480 else errors[len(self.server.calls) % len(errors)]

        self.assertEqual(self.complete(reply), ("performant-model", "fixed"))
        self.assertEqual({call[1] for call in self.server.calls}, {"performant-model"})
        self.assertLess(self.server.now[0], 480 + 60)  # noticed soon after the return
        self.assertLess(len(self.server.calls), 25)  # without hammering the proxy

    def test_falls_back_when_the_outage_lasts(self):
        def reply(now, model):
            return COOLDOWN if model == "performant-model" else answer("basic")

        self.assertEqual(self.complete(reply), ("basic-model", "basic"))
        self.assertGreaterEqual(self.server.now[0], 720)

    def test_falls_back_at_once_when_the_model_is_refused(self):
        def reply(now, model):
            return REFUSED if model == "performant-model" else answer("basic")

        self.assertEqual(self.complete(reply), ("basic-model", "basic"))
        self.assertEqual(self.delays, [])

    def test_waits_for_the_fallback_model_after_a_refusal(self):
        def reply(now, model):
            return REFUSED if model == "performant-model" else answer("basic") if now > 300 else COOLDOWN

        self.assertEqual(self.complete(reply), ("basic-model", "basic"))
        self.assertEqual([c[1] for c in self.server.calls].count("performant-model"), 1)

    def test_gives_up_at_the_deadline(self):
        with self.assertRaises(triage.LLMUnavailable):
            self.complete(lambda now, model: COOLDOWN)
        self.assertAlmostEqual(self.server.now[0], 1800)

    def test_does_not_retry_a_bad_key(self):
        with self.assertRaises(triage.LLMUnavailable):
            self.complete(lambda now, model: (401, b"{}", {}))
        self.assertEqual(len(self.server.calls), 1)

    def test_does_not_follow_redirects(self):
        with self.assertRaises(triage.LLMUnavailable):
            self.complete(lambda now, model: (302, b"", {"Location": "http://127.0.0.1:1/"}))
        self.assertEqual(len(self.server.calls), 1)

    def test_honors_retry_after(self):
        self.complete(lambda now, model: answer("ok") if now else (429, b"", {"Retry-After": "45"}))
        self.assertEqual(self.delays, [45])

    def test_removes_the_reasoning(self):
        self.assertEqual(self.complete(lambda now, model: answer("<think>hm</think>\nok"))[1], "ok")

    def test_configuration(self):
        env = {"LITELLM_MODEL": "performant-model,basic-model", "LITELLM_API_KEY": "key\n",
               "LITELLM_BASE_URL": "https://litellm.example.com/"}
        client = triage.LiteLLM.from_env(env)
        self.assertEqual(client.models, ["performant-model", "basic-model"])
        self.assertEqual(client.api_key, "key")
        self.assertEqual(client.url, "https://litellm.example.com/v1/chat/completions")
        self.assertIsNone(triage.LiteLLM.from_env({}))


class AggregateTest(unittest.TestCase):
    EVENT = ("[2026-12-30 11:44:05,640] [warning] imdsv1(!) (pid:%d:python3) called by -> (pid:7:bash) -> (pid:1:init)"
             " req details: get /latest/meta-data/iam/security-credentials/?token=synthetic-secret http/1.1,"
             " host: 169.254.169.254, authorization: bearer synthetic-secret, user-agent: boto3/1.9 (linux), accept: */*, ")

    def test_groups_calls_and_keeps_only_the_allowed_fields(self):
        event = self.EVENT % 42
        findings = triage.aggregate([
            event, self.EVENT % 43,
            event.split("] ", 1)[1],  # the copy printed on stdout
            event.replace("[warning] imdsv1(!)", "[debug] imdsv2"),
            "proc_name: python3",
        ])
        self.assertEqual(findings, [{
            "processes": ["python3", "bash", "init"], "method": "get", "user_agent": "boto3/1.9 (linux)",
            "path": "/latest/meta-data/iam/security-credentials/", "calls": 2}])

    def test_drops_command_lines(self):
        event = (self.EVENT % 42).replace(":python3)", ":python3 argv:python3 --password=synthetic-secret)")
        self.assertNotIn("synthetic-secret", json.dumps(triage.aggregate([event])))

    def test_missing_payload(self):
        findings = triage.aggregate(["[2026-12-30 11:44:26,603] [error] {missing payload} imdsv1(!) (pid:1:curl) req details: "])
        self.assertEqual((findings[0]["processes"], findings[0]["path"]), (["curl"], "unknown"))


if __name__ == "__main__":
    unittest.main()
