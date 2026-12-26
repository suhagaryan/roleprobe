import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from roleprobe import compare, config, engine, importer
from roleprobe.__main__ import main
from roleprobe.client import Response

BURP = Path(__file__).parent.parent / "demo" / "burp-export.xml"
NAMES = ["alice", "bob", "anonymous"]


class Files(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def write(self, data, name="input"):
        path = self.folder / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return str(path)

    def draft(self, data, **options):
        return importer.draft(self.write(data), NAMES, "alice", **options)

    def har(self, *requests):
        return {"log": {"entries": [{"request": {"method": "GET", "headers": [], **r}} for r in requests]}}


class BurpTests(Files):
    def test_draft_from_burp(self):
        plan, skipped = importer.draft(str(BURP), NAMES, "alice")
        self.assertEqual([c["name"] for c in plan["checks"]],
                         ["GET /api/invoices/1001", "GET /api/exports/7", "GET /api/orders/55", "PATCH /api/profiles/alice"])
        self.assertEqual(plan["target"], "http://127.0.0.1:5055")
        self.assertEqual(plan["checks"][3]["body"], {"city": "Test City"})
        self.assertEqual([label for label, _ in skipped], ["POST /api/login"])

    def test_no_secret_is_copied(self):
        text = json.dumps(importer.draft(str(BURP), NAMES, "alice"))
        self.assertNotIn("demo-alice", text)
        self.assertNotIn("demo-only", text)
        self.assertIn("Bearer ${BOB_TOKEN}", text)

    def test_draft_cannot_run_until_reviewed(self):
        plan, _ = importer.draft(str(BURP), NAMES, "alice")
        with self.assertRaisesRegex(config.ConfigError, "permission"):
            config.parse(plan)
        plan["authorized"] = True
        plan["identities"] = {name: {} for name in NAMES}
        self.assertEqual(len(config.parse(plan).checks), 4)

    def test_rejects_entities_and_other_xml(self):
        for text, reason in (('<!DOCTYPE items [<!ENTITY a "x">]><items/>', "entities"), ("<other/>", "not a Burp"), ("<items>", "valid Burp")):
            with self.assertRaisesRegex(config.ConfigError, reason):
                self.draft(text)


class HarTests(Files):
    def test_cookie_login_and_several_servers(self):
        har = self.har({"url": "https://app.test/api/me", "headers": [{"name": "Cookie", "value": "sid=private"}]},
                       {"url": "https://cdn.test/lib"})
        with self.assertRaisesRegex(config.ConfigError, "several servers"):
            self.draft(har)
        plan, skipped = self.draft(har, target="https://app.test:443/")
        self.assertEqual(plan["identities"]["bob"], {"headers": {"Cookie": "${BOB_COOKIE}"}})
        self.assertEqual(len(plan["checks"]), 1)
        self.assertEqual(skipped, [("1 request(s)", "sent to another server")])
        self.assertNotIn("private", json.dumps(plan))

    def test_secrets_in_address_or_body_are_left_out(self):
        plan, skipped = self.draft(self.har(
            {"url": "https://app.test/a?access_token=abc"},
            {"url": "https://app.test/b/eyJhbGciOiJI.eyJzdWIi.c2ln"},
            {"url": "https://app.test/c", "method": "POST", "postData": {"text": '{"user": {"password": "hunter2"}}'}},
            {"url": "https://app.test/d", "method": "POST", "postData": {"text": "a=1"}},
            {"url": "https://app.test/ok?page=2"}))
        self.assertEqual([c["path"] for c in plan["checks"]], ["/ok?page=2"])
        self.assertEqual(len(skipped), 4)
        self.assertNotIn("eyJhbGci", str(skipped))

    def test_same_path_with_different_bodies_gets_different_names(self):
        request = {"url": "https://app.test/q", "method": "POST"}
        plan, _ = self.draft(self.har({**request, "postData": {"text": '{"id": 1}'}}, {**request, "postData": {"text": '{"id": 2}'}}))
        self.assertEqual([c["name"] for c in plan["checks"]], ["POST /q", "POST /q (2)"])


class OpenApiTests(Files):
    SPEC = {"openapi": "3.0.3", "servers": [{"url": "https://api.test/v1"}],
            "components": {"parameters": {"Id": {"name": "id", "in": "path", "required": True, "schema": {"example": 7}}}},
            "paths": {"/orders/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}], "get": {}},
                      "/users/{name}": {"get": {"parameters": [{"name": "name", "in": "path", "required": True}]}},
                      "/notes": {"post": {"requestBody": {"content": {"application/json": {"example": {"text": "hi"}}}}}}}}

    def test_uses_examples_and_reports_missing_ones(self):
        plan, skipped = self.draft(self.SPEC)
        self.assertEqual([(c["method"], c["path"]) for c in plan["checks"]], [("GET", "/v1/orders/7"), ("POST", "/v1/notes")])
        self.assertEqual(skipped, [("GET /users/{name}", "no example for name")])

    def test_bad_files(self):
        for data in ("openapi: 3.0.0", [], {"swagger": "2.0"}, {"log": {}}, {"openapi": "3.0.0", "paths": {"/a": {"get": {"parameters": [{"$ref": "#/nope"}]}}}}):
            with self.assertRaises(config.ConfigError):
                self.draft(data)


class JudgementTests(unittest.TestCase):
    def outcome(self, text, **extra):
        check = config.Check("n", "/x", "a", ["a"], method="POST", **extra)
        return engine.classify(check, Response(200, text), Response(200, b'{"email":"a","total":4,"city":"x"}'))[0]

    def test_post_that_only_reads_is_judged_by_its_reply(self):
        self.assertEqual(self.outcome(b'{"error":"no"}'), engine.GRANTED)
        self.assertEqual(self.outcome(b'{"error":"no"}', changes_data=False), engine.UNCLEAR)
        self.assertEqual(self.outcome(b'{"error":"no"}', changes_data=False, markers=["secret"]), engine.DENIED)

    def test_write_without_its_marker_needs_review(self):
        self.assertEqual(self.outcome(b'{"error":"no"}', markers=["saved"]), engine.UNCLEAR)
        self.assertEqual(self.outcome(b'{"state":"saved"}', markers=["saved"]), engine.GRANTED)


class CompareTests(Files):
    def result(self, name, **verdicts):
        return self.write({"target": "https://a.test", "results": [
            {"check": k, "method": "GET", "path": f"/{k}", "identity": "bob", "verdict": v} for k, v in verdicts.items()]}, name)

    def run_main(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            return main(list(argv)), out.getvalue()

    def test_states(self):
        before = self.result("1", a="vulnerable", b="vulnerable", c="vulnerable", d="ok", e="vulnerable")
        after = self.result("2", a="ok", b="vulnerable", c="review", d="vulnerable")
        code, text = self.run_main("compare", before, after)
        self.assertEqual(code, 1)
        self.assertIn("1 fixed, 1 still open, 1 new, 2 not proven", text)

    def test_exit_codes(self):
        bad = self.result("1", a="vulnerable")
        self.assertEqual(self.run_main("compare", bad, self.result("2", a="ok"))[0], 0)
        self.assertEqual(self.run_main("compare", bad, self.result("3", a="skipped"))[0], 3)
        self.assertEqual(self.run_main("compare", bad, self.write("{}", "4"))[0], 2)

    def test_import_command_never_replaces_a_file(self):
        output = str(self.folder / "plan.json")
        command = ["import", str(BURP), "--accounts", "alice,bob", "--owner", "alice", "-o", output]
        self.assertEqual(self.run_main(*command)[0], 0)
        self.assertEqual(self.run_main(*command)[0], 2)


if __name__ == "__main__":
    unittest.main()
