"""Text, JSON and HTML reports. Tokens and response bodies are never included."""
import json
from datetime import datetime, timezone
from html import escape

from .engine import VULNERABLE

LABELS = {"vulnerable": "Exposed", "ok": "Correct", "blocked": "Wrongly blocked", "review": "Check by hand", "skipped": "Skipped"}
FIX = ("Check permission on the server for this exact record and action. Use the identity from the verified session, "
       "never one supplied in the request. Then add this case to your automated tests.")


def printable(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def findings(results):
    rank = {"critical": 0, "high": 1}
    return sorted((r for r in results if r.verdict == VULNERABLE), key=lambda r: rank[r.severity])


def as_text(results):
    lines = []
    for r in results:
        lines.append(f"{LABELS[r.verdict]:16} {r.identity:12} {r.check.method:6} {r.check.path}\n{'':16} {r.reason}")
    lines.append(f"\n{len(findings(results))} access control problem(s) found")
    return "\n".join(printable(part) for line in lines for part in line.split("\n"))


def as_json(plan, results):
    return json.dumps({"target": plan.target, "results": [{
        "check": r.check.name, "method": r.check.method, "path": r.check.path, "identity": r.identity,
        "allowed": r.identity in r.check.allow, "verdict": r.verdict, "severity": r.severity,
        "status": r.status, "reason": r.reason, "body_sha256_prefix": r.body_hash} for r in results]}, indent=2)


STYLE = """body{font:17px/1.6 system-ui,sans-serif;color:#18222d;max-width:1000px;margin:48px auto;padding:0 20px}
h1{font-size:2.2rem;line-height:1.15;margin:0 0 8px}h2{margin-top:48px}table{border-collapse:collapse;width:100%}
.scroll{overflow-x:auto}th,td{border:1px solid #c5ccd3;padding:10px 12px;text-align:left}th{background:#eef1f4}
.vulnerable{background:#a3201a;color:#fff;font-weight:700}.ok{background:#e2f2e8}.blocked,.review{background:#fff0c7}.skipped{color:#5a6570}
article{border:1px solid #c5ccd3;padding:20px 24px;margin:20px 0}h3{margin:0 0 8px}code{font-family:ui-monospace,monospace;overflow-wrap:anywhere}"""


def as_html(plan, results):
    names = list(plan.identities)
    grid = {(id(r.check), r.identity): r for r in results}
    rows = ""
    for check in plan.checks:
        cells = "".join(f'<td class="{grid[id(check), n].verdict}">{LABELS[grid[id(check), n].verdict]}</td>' for n in names)
        rows += f"<tr><th scope=row>{escape(check.name)}<br><code>{escape(check.method)} {escape(check.path)}</code></th>{cells}</tr>"
    issues = ""
    for r in findings(results):
        issues += (f"<article><h3>{r.severity.title()}: {escape(r.identity)} can use “{escape(r.check.name)}”</h3>"
                   f"<p><code>{escape(r.check.method)} {escape(r.check.path)}</code></p>"
                   f"<p><strong>Expected:</strong> only {escape(', '.join(r.check.allow))}.<br>"
                   f"<strong>Evidence:</strong> HTTP {r.status}, {escape(r.reason)}.<br><strong>Fix:</strong> {FIX}</p></article>")
    head = "".join(f"<th scope=col>{escape(n)}</th>" for n in names)
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f"<title>Access control report</title><style>{STYLE}</style></head><body><h1>Access control report</h1>"
            f"<p>{escape(plan.target)}, tested {when}</p><h2>Who can reach what</h2><div class=scroll><table><thead><tr>"
            f"<th scope=col>Check</th>{head}</tr></thead><tbody>{rows}</tbody></table></div><h2>Findings</h2>"
            f"{issues or '<p>No access control problems were found in the checks that ran.</p>'}</body></html>")
