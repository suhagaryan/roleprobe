import contextlib
import copy
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from demo.vulnerable_api import make_server
from roleprobe import config, engine, report
from roleprobe.__main__ import main
from roleprobe.client import Client, Response

PLAN = json.loads((Path(__file__).parent.parent / "demo" / "plan.json").read_text())


class Served(unittest.TestCase):
    def serve(self, server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def scan(self, fixed=False, writes=True):
        data = copy.deepcopy(PLAN)
        data["target"] = self.serve(make_server(fixed=fixed))
        data["requests_per_second"] = 50
        plan = config.parse(data)
        client = Client(plan.target, plan.rate)
        return plan, engine.run(plan, client, writes), client


class ScanTests(Served):
    def test_finds_every_planted_bug_and_nothing_else(self):
        _, results, _ = self.scan()
        found = {(r.check.path, r.identity, r.severity) for r in report.findings(results)}
        self.assertEqual(found, {
            ("/api/invoices/1001", "bob", "high"),
            ("/api/admin/users", "alice", "high"), ("/api/admin/users", "bob", "high"),
            ("/api/exports/7", "bob", "high"), ("/api/exports/7", "anonymous", "critical"),
            ("/api/profiles/alice", "bob", "critical")})

    def test_fixed_api_is_clean(self):
        _, results, _ = self.scan(fixed=True)
        self.assertEqual({r.verdict for r in results}, {"ok"})

    def test_writes_are_skipped_by_default(self):
        _, results, client = self.scan(writes=False)
        self.assertEqual({r.verdict for r in results if r.check.writes}, {"skipped"})
        self.assertEqual(client.sent, 16)

    def test_reports_hold_no_tokens_or_bodies(self):
        plan, results, _ = self.scan()
        for text in (report.as_text(results), report.as_json(plan, results), report.as_html(plan, results)):
            self.assertNotIn("demo-bob", text)
            self.assertNotIn("customers.csv", text)

    def test_html_escapes_names(self):
        data = copy.deepcopy(PLAN)
        data["checks"] = [dict(data["checks"][0], name="<script>x</script>")]
        plan = config.parse(data)
        results = [engine.Result(plan.checks[0], n, "vulnerable", "r", 200, "high") for n in plan.identities]
        self.assertNotIn("<script>", report.as_html(plan, results))

    def test_redirects_are_not_followed(self):
        hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/stolen")
                self.end_headers()

            def log_message(self, *args):
                pass

        client = Client(self.serve(HTTPServer(("127.0.0.1", 0), Handler)), 50)
        self.assertEqual(client.send("GET", "/start", {}).status, 302)
        self.assertEqual(hits, ["/start"])

    def test_command_line(self):
        data = dict(PLAN, target=self.serve(make_server()), requests_per_second=50)
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out:
            plan, page = Path(folder, "plan.json"), Path(folder, "report.html")
            plan.write_text(json.dumps(data))
            self.assertEqual(main([str(plan), "--html", str(page)]), 1)
            self.assertIn("Access control report", page.read_text())
        self.assertIn("5 access control problem(s)", out.getvalue())


class ClassifyTests(unittest.TestCase):
    def check(self, **extra):
        return config.Check("n", "/x", "a", ["a"], **extra)

    def test_soft_refusal_is_not_a_finding(self):
        reply = Response(200, b'{"error":"no"}')
        self.assertEqual(engine.classify(self.check(markers=["private"]), reply)[0], engine.DENIED)

    def test_similarity_ignores_key_order(self):
        self.assertEqual(engine.similarity(b'{"a":1,"b":2}', b'{"b":2,"a":1}'), 1)

    def test_different_body_without_marker_needs_review(self):
        base = Response(200, b'{"email":"a","total":4,"city":"x"}')
        self.assertEqual(engine.classify(self.check(), Response(200, b'{"error":"no"}'), base)[0], engine.UNCLEAR)

    def test_rate_limit_and_errors_are_unclear(self):
        for reply in (Response(429), Response(500), Response(0, error="TimeoutError")):
            self.assertEqual(engine.classify(self.check(), reply)[0], engine.UNCLEAR)

    def test_failed_owner_request_proves_nothing(self):
        plan = config.parse(PLAN)
        client = mock.Mock()
        client.send.return_value = Response(404)
        self.assertEqual({r.verdict for r in engine.run(plan, client, True)}, {"review", "blocked"})


class ConfigTests(unittest.TestCase):
    def bad(self, change, text):
        data = copy.deepcopy(PLAN)
        change(data)
        with self.assertRaisesRegex(config.ConfigError, text):
            config.parse(data)

    def test_needs_permission_flag(self):
        self.bad(lambda d: d.pop("authorized"), "permission")

    def test_path_cannot_leave_the_target(self):
        for path in ("//evil.test/x", "http://evil.test", "@evil.test/", "/a\r\nX: 1"):
            self.bad(lambda d: d["checks"][0].update(path=path), "path must")

    def test_unknown_identity_and_field(self):
        self.bad(lambda d: d["checks"][0].update(allow=["alice", "eve"]), "unknown identity")
        self.bad(lambda d: d["checks"][0].update(alow=[]), "unknown fields")

    def test_rate_limit(self):
        self.bad(lambda d: d.update(requests_per_second=5000), "requests_per_second")

    def test_tokens_from_environment(self):
        with mock.patch.dict(os.environ, {"RP_TOKEN": "abc"}):
            self.assertEqual(config.expand("Bearer ${RP_TOKEN}"), "Bearer abc")
        with self.assertRaises(config.ConfigError):
            config.expand("${RP_NOT_SET_ANYWHERE}")


if __name__ == "__main__":
    unittest.main()
