"""Turn a Burp export, HAR file or OpenAPI document into a draft plan.

Session headers are never copied. Requests that carry a secret in the address or body are left out.
"""
import base64
import binascii
import json
import re
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from .config import METHODS, SAFE_METHODS, ConfigError, need, safe_path

MAX_FILE = 100_000_000
SESSION_HEADERS = {"authorization": "Authorization", "cookie": "Cookie", "x-api-key": "X-API-Key"}
STATIC = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|mp4)$", re.I)
SECRET_NAME = re.compile(r"passw|passwd|secret|token|api[-_]?key|session|jwt|signature|credential|^(?:sig|otp|pin|code|auth)$", re.I)
JWT = re.compile(r"eyJ[\w-]{8,}\.[\w-]+\.")


@dataclass
class Captured:
    method: str
    origin: str
    path: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""


def origin_of(url):
    """Return scheme://host[:port], without the port when it is the default one."""
    parts = urlsplit(url)
    need(parts.scheme in ("http", "https") and parts.hostname, "address must start with http:// or https://")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    default = {"http": 80, "https": 443}[parts.scheme]
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port and parts.port != default else "")


def path_of(url):
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def read_burp(text):
    # Burp includes a DTD but never entities. Refusing them stops entity expansion attacks.
    need("<!ENTITY" not in text.upper(), "the XML file defines entities, which a Burp export never does")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise ConfigError(f"not a valid Burp XML file: {error}") from error
    need(root.tag == "items", "this XML file is not a Burp export. In Burp, use Save items")
    for item in root.iter("item"):
        node = item.find("request")
        raw = (node.text or "") if node is not None else ""
        if node is not None and node.get("base64") == "true":
            try:
                data = base64.b64decode(raw)
            except binascii.Error as error:
                raise ConfigError("a request in the Burp file is not valid base64") from error
        else:
            data = raw.encode()
        head, _, body = data.replace(b"\r\n", b"\n").partition(b"\n\n")
        lines = head.decode("latin-1").split("\n")
        headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
        url = item.findtext("url", "")
        yield Captured(item.findtext("method") or lines[0].split(" ")[0], origin_of(url), path_of(url), headers, body)


def read_har(data):
    try:
        for entry in data["log"]["entries"]:
            request = entry["request"]
            headers = {h["name"]: h["value"] for h in request.get("headers", [])}
            body = (request.get("postData") or {}).get("text") or ""
            if urlsplit(request["url"]).scheme in ("http", "https"):
                yield Captured(request["method"], origin_of(request["url"]), path_of(request["url"]), headers, body.encode())
    except (KeyError, TypeError, AttributeError) as error:
        raise ConfigError("not a valid HAR file") from error


def example_of(item):
    """Find an example value in an OpenAPI parameter or media type."""
    schema = item.get("schema") or {}
    for source in (item, schema):
        if "example" in source:
            return source["example"]
    for example in (item.get("examples") or {}).values():
        if isinstance(example, dict) and "value" in example:
            return example["value"]
    return schema.get("default", (schema.get("enum") or [None])[0])


def read_openapi(data, skipped):
    need(str(data.get("openapi", "")).startswith("3"), "only OpenAPI 3 documents are supported")

    def resolve(item):
        for _ in range(10):
            if "$ref" not in item:
                return item
            need(item["$ref"].startswith("#/"), "references to other files are not supported")
            target = data
            for part in item["$ref"][2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
            item = target
        raise ConfigError("the OpenAPI document has circular references")

    try:
        server = str(((data.get("servers") or [{}])[0]).get("url", "")).rstrip("/")
        origin = origin_of(server) if server.startswith("http") else ""
        base = urlsplit(server).path
        for template, methods in data.get("paths", {}).items():
            for method, operation in methods.items():
                if method.upper() not in METHODS:
                    continue
                label, path, query, missing = f"{method.upper()} {template}", template, [], ""
                both = [resolve(p) for p in [*methods.get("parameters", []), *operation.get("parameters", [])]]
                for item in {(p["name"], p["in"]): p for p in both}.values():
                    value = example_of({**item, "schema": resolve(item.get("schema") or {})})
                    if value is None and (item.get("required") or item["in"] == "path"):
                        missing = item["name"]
                    elif value is not None and item["in"] == "path":
                        path = path.replace("{%s}" % item["name"], quote(str(value), safe=""))
                    elif value is not None and item["in"] == "query" and item.get("required"):
                        query.append((item["name"], value))
                body = b""
                if operation.get("requestBody"):
                    media = resolve(operation["requestBody"]).get("content", {}).get("application/json")
                    value = example_of({**media, "schema": resolve(media.get("schema") or {})}) if media else None
                    if value is None:
                        missing = missing or "a JSON request body"
                    else:
                        body = json.dumps(value).encode()
                if missing or "{" in path:
                    skipped.append((label, f"no example for {missing or 'a path value'}"))
                    continue
                yield Captured(method.upper(), origin, base + path + (f"?{urlencode(query)}" if query else ""), {}, body)
    except (KeyError, TypeError, AttributeError) as error:
        raise ConfigError(f"the OpenAPI document could not be read ({type(error).__name__}: {error})") from error


def read_file(path, skipped):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE + 1)
        need(len(raw) <= MAX_FILE, "the file is larger than 100 MB. Export fewer requests")
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"could not read {path}: {error}") from error
    if text.lstrip().startswith("<"):
        return list(read_burp(text))
    try:
        data = json.loads(text)
    except ValueError as error:
        raise ConfigError("expected a Burp XML, HAR or OpenAPI JSON file. Convert YAML to JSON first") from error
    need(isinstance(data, dict), "expected a HAR or OpenAPI JSON file")
    return list(read_har(data) if "log" in data else read_openapi(data, skipped))


def has_secret(value):
    if isinstance(value, dict):
        return any((SECRET_NAME.search(str(k)) and v) or has_secret(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_secret(v) for v in value)
    return isinstance(value, str) and bool(JWT.search(value))


def draft(path, names, owner, target=None):
    """Return (plan, skipped). The plan is not authorised, so it cannot run until someone has reviewed it."""
    need(len(names) >= 2 and len(set(names)) == len(names), "give at least two different account names")
    need(owner in names, f"the owner {owner} is not one of the account names")
    skipped = []
    requests = read_file(path, skipped)
    if target:
        base = urlsplit(target).path.rstrip("/")
        need(not base, "--target must be only the address, such as https://staging.example.com")
        target = origin_of(target)
    origins = sorted({r.origin for r in requests if r.origin})
    if not target:
        need(origins, "no server address found. Add --target https://...")
        need(len(origins) == 1, "the file has several servers. Choose one with --target: " + ", ".join(origins[:20]))
        target = origins[0]

    checks, seen, sessions, other_hosts = [], set(), set(), 0
    for r in requests:
        method = r.method.upper()
        label = f"{method} {r.path.split('?')[0]}"
        if r.origin and r.origin != target:
            other_hosts += 1
            continue
        if method == "OPTIONS" or method not in METHODS or STATIC.search(r.path.split("?")[0]):
            continue
        if not safe_path(r.path):
            skipped.append((label, "unusual characters in the path"))
            continue
        body = None
        if r.body and method not in ("GET", "HEAD"):
            try:
                body = json.loads(r.body)
            except ValueError:
                skipped.append((label, "the body is not JSON"))
                continue
        if has_secret(dict(parse_qsl(urlsplit(r.path).query))) or JWT.search(r.path) or has_secret(body):
            skipped.append((JWT.sub("[secret]", label), "has a password or token in the address or body"))
            continue
        key = (method, r.path, json.dumps(body, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        sessions |= {SESSION_HEADERS[h.strip().lower()] for h in r.headers if h.strip().lower() in SESSION_HEADERS}
        name, count = label, 2
        while name in {c["name"] for c in checks}:
            name, count = f"{label} ({count})", count + 1
        check = {"name": name, "method": method, "path": r.path, "owner": owner, "allow": [owner]}
        if body is not None:
            check["body"] = body
        if method not in SAFE_METHODS:
            check["changes_data"] = True
        checks.append(check)
    if other_hosts:
        skipped.append((f"{other_hosts} request(s)", "sent to another server"))
    need(checks, "no usable requests found" + (f" for {target}" if target else ""))

    def headers(name):
        prefix = re.sub(r"\W", "_", name, flags=re.ASCII).upper()
        prefix = f"_{prefix}" if prefix[:1].isdigit() else prefix
        values = {"Authorization": f"Bearer ${{{prefix}_TOKEN}}", "Cookie": f"${{{prefix}_COOKIE}}",
                  "X-API-Key": f"${{{prefix}_API_KEY}}"}
        return {h: values[h] for h in sorted(sessions or {"Authorization"})}

    identities = {name: {} if name == "anonymous" else {"headers": headers(name)} for name in names}
    return {"authorized": False, "target": target, "identities": identities, "checks": checks}, skipped
