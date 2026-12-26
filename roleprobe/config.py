"""Load and validate the test plan."""
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    pass


@dataclass
class Check:
    name: str
    path: str
    owner: str
    allow: list
    method: str = "GET"
    markers: list = field(default_factory=list)
    body: object = None
    changes_data: bool = True

    @property
    def writes(self):
        return self.method not in SAFE_METHODS and self.changes_data


@dataclass
class Plan:
    target: str
    identities: dict
    checks: list
    rate: float


def expand(value):
    """Replace ${NAME} with an environment variable so tokens stay out of the file."""
    def lookup(match):
        if match[1] not in os.environ:
            raise ConfigError(f"environment variable {match[1]} is not set")
        return os.environ[match[1]]
    return VARIABLE.sub(lookup, value)


def need(condition, message):
    if not condition:
        raise ConfigError(message)


def safe_path(path):
    """True when the path cannot send a request to another host."""
    return (path.startswith("/") and not path.startswith("//") and "\\" not in path and path.isascii()
            and path.isprintable() and " " not in path)


def parse(data):
    need(isinstance(data, dict), "the plan must be a JSON object")
    need(data.get("authorized") is True, 'set "authorized": true only if you have permission to test this target')
    target = str(data.get("target", "")).rstrip("/")
    parts = urlsplit(target)
    need(parts.scheme in ("http", "https") and parts.hostname, "target must be an http or https address")
    need(not parts.query and not parts.fragment and not parts.username, "target must not contain a query, fragment or login")

    identities = {}
    need(isinstance(data.get("identities"), dict) and len(data["identities"]) >= 2, "add at least two identities")
    for name, item in data["identities"].items():
        headers = item.get("headers", {}) if isinstance(item, dict) else None
        need(isinstance(headers, dict), f"identity {name}: headers must be an object")
        identities[name] = {str(k): expand(str(v)) for k, v in headers.items()}
        need(not any(c in f"{k}{v}" for k, v in identities[name].items() for c in "\r\n"),
             f"identity {name}: headers must not contain line breaks")

    checks = []
    need(isinstance(data.get("checks"), list) and data["checks"], "add at least one check")
    for number, item in enumerate(data["checks"], 1):
        need(isinstance(item, dict), f"check {number} must be an object")
        label = f"check {number} ({item.get('name', 'unnamed')})"
        unknown = set(item) - {"name", "path", "owner", "allow", "method", "markers", "body", "changes_data"}
        need(not unknown, f"{label}: unknown fields {', '.join(sorted(unknown))}")
        for key in ("name", "path", "owner"):
            need(isinstance(item.get(key), str) and item[key], f"{label}: {key} is required")
        path = item["path"]
        # Keeps every request on the approved host.
        need(safe_path(path), f"{label}: path must be a plain path that starts with one /")
        allow = item.get("allow", [item["owner"]])
        need(isinstance(allow, list), f"{label}: allow must be a list")
        for name in [item["owner"], *allow]:
            need(name in identities, f"{label}: unknown identity {name}")
        need(item["owner"] in allow, f"{label}: the owner must be in allow")
        method = str(item.get("method", "GET")).upper()
        need(method in METHODS, f"{label}: unsupported method {method}")
        markers = item.get("markers", [])
        need(isinstance(markers, list) and all(isinstance(m, str) and m for m in markers), f"{label}: markers must be a list of text")
        changes = item.get("changes_data", True)
        need(isinstance(changes, bool), f"{label}: changes_data must be true or false")
        checks.append(Check(item["name"], path, item["owner"], allow, method, markers, item.get("body"), changes))
    try:
        rate = float(data.get("requests_per_second", 5))
    except (TypeError, ValueError):
        rate = 0
    need(0 < rate <= 50, "requests_per_second must be between 0 and 50")
    return Plan(target, identities, checks, rate)


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return parse(json.load(handle))
    except (OSError, ValueError) as error:
        raise ConfigError(str(error)) from error
