import http.server
import io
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


CONTAINER = "0123456789ab"


def event(path="/latest/meta-data/", network="pod", token="none", container=CONTAINER, process="python3", pid=42, context=None):
    if context is None:
        context = " context: network=%s token=%s container=%s" % (network, token, container)
    return ("[2026-12-30 11:44:05,640] [warning] imdsv1(!) (pid:%d:%s) called by -> (pid:7:bash) -> (pid:1:init)%s"
            " req details: get %s http/1.1, host: 169.254.169.254, authorization: bearer synthetic-secret,"
            " user-agent: boto3/1.9 (linux), accept: */*, " % (pid, process, context, path))


def usage(request="get /latest/meta-data/", network="pod", token="used"):
    return ("[2026-12-30 11:44:05,640] [info] imdsv2 (pid:42:agent) context: network=%s token=%s container=%s"
            " usage: %s http/1.1, user-agent: sdk/1" % (network, token, CONTAINER, request))


def pod(owner_kind, owner_name, labels=None, **status):
    return {
        "metadata": {"namespace": "shop", "name": "pod-x", "labels": labels or {},
                     "ownerReferences": [{"kind": owner_kind, "name": owner_name, "controller": True}]},
        "status": status,
    }


class AggregateTest(unittest.TestCase):
    def finding(self, *args, containers=None, **kwargs):
        return self.only(triage.aggregate([event(*args, **kwargs)], containers))

    def only(self, findings):
        self.assertEqual(len(findings), 1)
        return findings[0]

    def test_groups_calls_and_keeps_only_the_allowed_fields(self):
        line = event("/latest/meta-data/iam/security-credentials/role?token=synthetic-secret")
        finding = self.only(triage.aggregate([
            line, line.replace("pid:42", "pid:43"), event("/latest/meta-data/"),
            line.split("] ", 1)[1],  # the copy printed on stdout
            line.replace("[warning] imdsv1(!)", "[debug] imdsv2"),
            "proc_name: python3",
        ], {CONTAINER: ("shop/Deployment/api", "api:1")}))
        for field in ("diagnosis", "impact_reason"):
            self.assertTrue(finding.pop(field))
        self.assertEqual(finding, {
            "imds": "v1", "processes": ["python3", "bash", "init"], "user_agent": "boto3/1.9 (linux)", "cloud": "",
            "requests": ["get /latest/meta-data/iam/security-credentials/role (2)", "get /latest/meta-data/ (1)"],
            "network": "pod", "token": "none", "workload": "shop/Deployment/api", "image": "api:1", "impact": "none",
            "reads_node_role_credentials": True})

    def test_drops_command_lines(self):
        finding = self.finding(process="python3 argv:python3 --password=synthetic-secret")
        self.assertNotIn("synthetic-secret", json.dumps(finding))
        self.assertEqual(finding["processes"], ["python3", "bash", "init"])

    def test_missing_payload(self):
        finding = self.only(triage.aggregate([
            "[2026-12-30 11:44:26,603] [error] {missing payload} imdsv1(!) (pid:1:curl) req details: "]))
        self.assertEqual((finding["processes"], finding["requests"]), (["curl"], ["unknown unknown (1)"]))

    def test_logs_of_older_versions(self):
        finding = self.finding(context="")
        self.assertEqual((finding["network"], finding["token"], finding["workload"]), ("unknown", "not logged", "unknown"))
        self.assertIn("version of the analyzer", finding["diagnosis"])
        self.assertEqual(finding["impact"], "to check")

    def test_workload(self):
        self.assertEqual(self.finding()["workload"], "unknown")
        self.assertEqual(self.finding(network="host", container="none")["workload"], "not in a container")

    def test_imdsv1_diagnosis(self):
        for network, token, expected in (
            ("pod", "requested", "hop limit is already 1"),
            ("host", "requested", "hop limit is not the cause"),
            ("unknown", "requested", "supports IMDSv2"),
            ("pod", "used", "one of its libraries"),
            ("host", "none", "did not ask for a token"),
            ("host", "unknown", "started before the analyzer"),
        ):
            with self.subTest(network=network, token=token):
                self.assertIn(expected, self.finding(network=network, token=token)["diagnosis"])

    def test_impact(self):
        for line, expected in (
            (usage(), "BREAKS"),
            (usage(network="host"), "none"),
            (usage("put /latest/api/token", token="requested"), "none"),
            (usage(network="unknown"), "to check"),
            (event(network="host"), "none"),
            (event(token="requested"), "none"),
            (event(token="unknown"), "to check"),
            (event(process="ztunnel-1"), "to check"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self.only(triage.aggregate([line]))["impact"], expected)

    def test_imdsv2_caller(self):
        finding = self.only(triage.aggregate([
            usage("put /latest/api/token", token="requested"),
            usage("get /latest/meta-data/network/interfaces/macs/0a:1b:2c:3d:4e:5f/subnet-id"),
            usage("get /latest/meta-data/network/interfaces/macs/0a:1b:2c:3d:4e:60/subnet-id"),
        ]))
        self.assertEqual((finding["token"], finding["impact"]), ("used", "BREAKS"))
        self.assertEqual(sorted(finding["requests"]), [
            "get /latest/meta-data/network/interfaces/macs/*/subnet-id", "put /latest/api/token"])
        self.assertFalse(finding["reads_node_role_credentials"])

    def test_requests_are_limited(self):
        finding = self.only(triage.aggregate(usage("get /latest/%d" % i) for i in range(20)))
        self.assertEqual((len(finding["requests"]), finding["requests"][-1]), (16, "and 5 others"))

    def test_other_clouds(self):
        azure = self.finding("/metadata/instance/compute?api-version=2021-12-13&format=json")
        self.assertEqual((azure["cloud"], azure["impact"]), ("Azure", "none"))
        self.assertEqual(self.finding("/computemetadata/v1/project/")["cloud"], "Google Cloud")
        self.assertEqual(self.finding()["cloud"], "")

    def test_report_starts_with_what_breaks(self):
        findings = triage.aggregate([event(network="host"), usage()], {CONTAINER: ("shop/Deployment/api", "api:1")})
        report = triage.format_findings(findings)
        self.assertTrue(report.startswith("shop/Deployment/api: IMDSv2\n"))
        self.assertIn("  BREAKS    shop/Deployment/api\n", report)
        self.assertNotIn("IMDS_LOG_V2_USAGE", report)
        self.assertIn("IMDS_LOG_V2_USAGE", triage.format_findings(triage.aggregate([event()])))


class ContainersTest(unittest.TestCase):
    def test_workloads(self):
        def status(prefix, **extra):
            return [dict({"containerID": "containerd://" + prefix * 64, "image": "image-" + prefix}, **extra)]

        restarted = {"lastState": {"terminated": {"containerID": "containerd://" + "d" * 64}}}
        containers = triage.index_containers([
            pod("ReplicaSet", "api-5d9c", {"pod-template-hash": "5d9c"}, containerStatuses=status("a", **restarted),
                initContainerStatuses=status("b")),
            pod("Job", "backup-29384756", containerStatuses=status("c")),
            pod("DaemonSet", "agent", containerStatuses=status("e")),
            {"metadata": {"namespace": "shop", "name": "alone"}, "status": {"containerStatuses": status("f")}},
            {"metadata": {"namespace": "shop", "name": "pending"}, "status": {"containerStatuses": [{"image": "x"}]}},
        ])
        self.assertEqual(containers, {
            "a" * 12: ("shop/Deployment/api", "image-a"), "d" * 12: ("shop/Deployment/api", "image-a"),
            "b" * 12: ("shop/Deployment/api", "image-b"), "c" * 12: ("shop/CronJob/backup", "image-c"),
            "e" * 12: ("shop/DaemonSet/agent", "image-e"), "f" * 12: ("shop/Pod/alone", "image-f"),
        })


class KubernetesTest(unittest.TestCase):
    """The client of the API, without its constructor, which needs the files of a pod."""

    def client(self, responses):
        client = object.__new__(triage.Kubernetes)
        client.namespace, client.requests = "monitoring", []

        def get(path, **query):
            client.requests.append((path, query))
            response = responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return io.BytesIO(response)

        client.get = get
        return client

    def test_reads_every_page(self):
        client = self.client([b'{"metadata": {"continue": "next"}, "items": [1]}', b'{"metadata": {}, "items": [2]}'])
        self.assertEqual(list(client.pods("/pods")), [1, 2])
        self.assertEqual(client.requests[1], ("/pods", {"limit": 200, "continue": "next"}))

    def test_works_without_access_to_the_pods(self):
        with mock.patch.object(triage, "log"):
            self.assertEqual(self.client([OSError("403")]).containers(), {})

    def test_logs(self):
        pods = b'{"metadata": {}, "items": [{"metadata": {"name": "a"}}, {"metadata": {"name": "b"}}]}'
        with mock.patch.object(triage, "log"):
            client = self.client([pods, b"one\ntwo\n", OSError("timeout")])
            self.assertEqual(list(client.logs(60)), ["one\n", "two\n"])
            with self.assertRaises(SystemExit):
                list(self.client([pods, OSError("x"), OSError("x")]).logs(60))


if __name__ == "__main__":
    unittest.main()
