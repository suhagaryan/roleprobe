"""Compare two JSON results to show what a retest fixed."""
import json

from .config import ConfigError
from .report import printable

FIXED, OPEN, NEW, UNPROVEN = "Fixed", "Still open", "New", "Not proven"


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        rows = {(r["check"], r["method"], r["path"], r["identity"]): r["verdict"] for r in data["results"]}
        return data["target"], rows
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ConfigError(f"{path} is not a roleprobe JSON result") from error


def compare(before, after):
    """A problem counts as fixed only when the same check ran again and access was refused."""
    changes = []
    for key in dict.fromkeys([*before, *after]):
        old, new = before.get(key), after.get(key)
        if new == "vulnerable":
            changes.append((OPEN if old == "vulnerable" else NEW, key))
        elif old == "vulnerable":
            changes.append((FIXED if new == "ok" else UNPROVEN, key))
    order = [NEW, OPEN, UNPROVEN, FIXED]
    return sorted(changes, key=lambda change: order.index(change[0]))


def as_text(changes):
    lines = [f"{state:12} {identity:12} {method:6} {path}" for state, (_, method, path, identity) in changes]
    counts = ", ".join(f"{sum(s == state for s, _ in changes)} {state.lower()}" for state in (FIXED, OPEN, NEW, UNPROVEN))
    return "\n".join(printable(line) for line in [*lines, "", counts])


def exit_code(changes):
    states = {state for state, _ in changes}
    return 1 if states & {OPEN, NEW} else 3 if UNPROVEN in states else 0
