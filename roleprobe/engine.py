"""Compare what each identity can reach with what the plan allows."""
import difflib
import hashlib
import json
from dataclasses import dataclass

GRANTED, DENIED, UNCLEAR = "granted", "denied", "unclear"
VULNERABLE, OK, BLOCKED, REVIEW, SKIPPED = "vulnerable", "ok", "blocked", "review", "skipped"
SIMILAR = 0.9


@dataclass
class Result:
    check: object
    identity: str
    verdict: str
    reason: str
    status: int = 0
    severity: str = ""
    body_hash: str = ""


def similarity(first, second):
    """Compare bodies from 0 to 1. JSON is normalised so key order does not matter."""
    def normal(body):
        text = body[:20_000].decode(errors="replace")
        try:
            return json.dumps(json.loads(text), sort_keys=True, indent=0).splitlines()
        except ValueError:
            return text.splitlines()
    return difflib.SequenceMatcher(None, normal(first), normal(second), autojunk=False).ratio()


def classify(check, response, baseline=None):
    """Decide whether a response really gave access. Returns (outcome, reason)."""
    status = response.status
    if response.error:
        return UNCLEAR, f"request failed: {response.error}"
    if status in (401, 403, 404):
        return DENIED, f"server refused with {status}"
    if 300 <= status < 400:
        return DENIED, f"server redirected with {status}"
    if not 200 <= status < 300:
        return UNCLEAR, f"unexpected status {status}"
    if check.writes and not check.markers:
        return GRANTED, f"write accepted with {status}"
    if check.markers:
        text = response.body.decode(errors="replace")
        if any(marker in text for marker in check.markers):
            return GRANTED, "response contains private marker text"
        if check.writes:  # The change may still have happened, so do not call it safe.
            return UNCLEAR, f"status {status}, but the marker is missing. Check whether the data changed"
        return DENIED, f"status {status}, but the private marker is missing"
    if baseline is None:
        return GRANTED, f"status {status}"
    score = similarity(baseline.body, response.body)
    if score >= SIMILAR:
        return GRANTED, f"response is {score:.0%} the same as the owner's"
    return UNCLEAR, f"status {status}, but only {score:.0%} the same as the owner's. Add a marker to be sure"


def severity_for(check, headers):
    return "critical" if check.writes or not headers else "high"


def judge(check, identity, headers, response, baseline=None):
    outcome, reason = classify(check, response, baseline)
    allowed = identity in check.allow
    verdict = {
        (True, GRANTED): OK, (False, DENIED): OK,
        (True, DENIED): BLOCKED, (False, GRANTED): VULNERABLE,
    }.get((allowed, outcome), REVIEW)
    severity = severity_for(check, headers) if verdict == VULNERABLE else ""
    digest = hashlib.sha256(response.body).hexdigest()[:16] if response.body else ""
    return Result(check, identity, verdict, reason, response.status, severity, digest)


def run_check(check, plan, client):
    def send(name):
        return client.send(check.method, check.path, plan.identities[name], check.body)

    others = [name for name in plan.identities if name != check.owner]
    if check.writes:
        # Outsiders go first, so the owner's own change cannot hide a problem.
        order = [n for n in others if n not in check.allow] + [n for n in others if n in check.allow] + [check.owner]
        results = [judge(check, n, plan.identities[n], send(n)) for n in order]
        if results[-1].verdict != OK:
            for result in results[:-1]:
                if result.verdict == OK and result.identity not in check.allow:
                    result.verdict, result.reason = REVIEW, "the owner's request also failed, so this proves nothing"
        return results

    baseline = send(check.owner)
    own = judge(check, check.owner, plan.identities[check.owner], baseline)
    if own.verdict != OK:
        own.verdict = REVIEW
        return [own] + [Result(check, n, REVIEW, "not tested because the owner's request did not work") for n in others]
    return [own] + [judge(check, n, plan.identities[n], send(n), baseline) for n in others]


def run(plan, client, allow_writes=False):
    results = []
    for check in plan.checks:
        if check.writes and not allow_writes:
            results += [Result(check, n, SKIPPED, "changes data, so it needs --allow-writes") for n in plan.identities]
        else:
            results += run_check(check, plan, client)
    return results
