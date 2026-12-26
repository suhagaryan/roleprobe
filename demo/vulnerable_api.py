#!/usr/bin/env python3
"""A deliberately broken API for practice. Listens on this computer only.

Run with --fixed to see the same API with its access checks repaired.
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"demo-alice": "alice", "demo-bob": "bob", "demo-admin": "admin"}
INVOICES = {"1001": {"owner": "alice", "email": "alice@example.test", "total": 420},
            "1002": {"owner": "bob", "email": "bob@example.test", "total": 95}}


def make_server(port=0, fixed=False):
    profiles = {"alice": {"name": "Alice", "city": "Pune"}, "bob": {"name": "Bob", "city": "Leeds"}}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, data):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def user(self):
            return TOKENS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

        def do_GET(self):
            user = self.user()
            parts = self.path.strip("/").split("/")
            if parts[:2] == ["api", "exports"] and len(parts) == 3:
                # Bug 1: no login check at all.
                if fixed and user not in ("alice", "admin"):
                    return self.reply(403, {"error": "forbidden"})
                return self.reply(200, {"file": "customers.csv", "row": "alice@example.test"})
            if not user:
                return self.reply(401, {"error": "sign in first"})
            if parts[:2] == ["api", "invoices"] and len(parts) == 3:
                invoice = INVOICES.get(parts[2])
                # Bug 2: any signed-in user can read any invoice (IDOR).
                if not invoice or (fixed and user not in (invoice["owner"], "admin")):
                    return self.reply(404, {"error": "not found"})
                return self.reply(200, invoice)
            if parts == ["api", "admin", "users"]:
                # Bug 3: checks login but not role.
                if fixed and user != "admin":
                    return self.reply(403, {"error": "admins only"})
                return self.reply(200, {"users": sorted(TOKENS.values()), "plan": "internal"})
            if parts[:2] == ["api", "orders"] and len(parts) == 3:
                # Correct, but refuses with status 200. Simple scanners report this by mistake.
                if user not in ("alice", "admin"):
                    return self.reply(200, {"error": "you cannot view this order"})
                return self.reply(200, {"order": parts[2], "ship_to": "12 Example Road"})
            return self.reply(404, {"error": "not found"})

        def do_PATCH(self):
            size = min(int(self.headers.get("Content-Length", 0)), 10_000)
            raw = self.rfile.read(size)
            user = self.user()
            if not user:
                return self.reply(401, {"error": "sign in first"})
            name = self.path.rsplit("/", 1)[-1]
            if not self.path.startswith("/api/profiles/") or name not in profiles:
                return self.reply(404, {"error": "not found"})
            # Bug 4: any signed-in user can edit any profile.
            if fixed and user not in (name, "admin"):
                return self.reply(403, {"error": "forbidden"})
            try:
                profiles[name]["city"] = str(json.loads(raw)["city"])[:100]
            except (ValueError, KeyError, TypeError):
                return self.reply(400, {"error": "send a city"})
            return self.reply(200, profiles[name])

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=5055)
    parser.add_argument("--fixed", action="store_true")
    options = parser.parse_args()
    server = make_server(options.port, options.fixed)
    print(f"{'Fixed' if options.fixed else 'Vulnerable'} demo API on http://127.0.0.1:{options.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
