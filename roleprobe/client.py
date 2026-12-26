"""A small HTTP client that stays on target and never follows redirects."""
import http.client
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

MAX_BODY = 1_000_000


@dataclass
class Response:
    status: int
    body: bytes = b""
    error: str = ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # A redirect could send a token to another host.


class Client:
    def __init__(self, target, rate, timeout=10):
        self.target = target
        self.delay = 1 / rate
        self.timeout = timeout
        self.next_time = 0.0
        self.sent = 0
        self.opener = urllib.request.build_opener(NoRedirect)

    def send(self, method, path, headers, body=None):
        time.sleep(max(0, self.next_time - time.monotonic()))
        self.next_time = time.monotonic() + self.delay
        self.sent += 1
        headers = {"User-Agent": "roleprobe/1.0", "Accept": "application/json, */*", **headers}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        try:
            request = urllib.request.Request(self.target + path, data=data, headers=headers, method=method)
            try:
                reply = self.opener.open(request, timeout=self.timeout)
            except urllib.error.HTTPError as error:
                reply = error
            with reply:
                return Response(reply.status, reply.read(MAX_BODY))
        except (OSError, ValueError, http.client.HTTPException) as error:
            return Response(0, error=type(error).__name__)
