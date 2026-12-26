import argparse
import json
import sys
from pathlib import Path

from . import compare, config, engine, importer, report
from .client import Client


def run_plan(argv):
    parser = argparse.ArgumentParser(prog="roleprobe", description="Test API access control using accounts you own.",
                                     epilog="Other commands: roleprobe import --help, roleprobe compare --help")
    parser.add_argument("plan", help="JSON test plan")
    parser.add_argument("--allow-writes", action="store_true", help="also run checks that change data")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    plan = config.load(args.plan)
    results = engine.run(plan, Client(plan.target, plan.rate), args.allow_writes)
    print(report.as_json(plan, results) if args.json else report.as_text(results))
    if args.html:
        Path(args.html).write_text(report.as_html(plan, results), encoding="utf-8")
    if report.findings(results):
        return 1
    return 3 if any(r.verdict in ("review", "blocked") for r in results) else 0


def run_import(argv):
    parser = argparse.ArgumentParser(prog="roleprobe import", description="Make a draft plan from captured requests.")
    parser.add_argument("file", help="Burp XML, HAR or OpenAPI 3 JSON file")
    parser.add_argument("--accounts", required=True, metavar="NAMES", help="test accounts, such as alice,bob,anonymous")
    parser.add_argument("--owner", required=True, help="account that made the requests")
    parser.add_argument("--target", help="server to keep, such as https://staging.example.com")
    parser.add_argument("-o", "--output", default="plan.json", help="new file to write (default: plan.json)")
    args = parser.parse_args(argv)
    names = [name.strip() for name in args.accounts.split(",") if name.strip()]
    plan, skipped = importer.draft(args.file, names, args.owner, args.target)
    with open(args.output, "x", encoding="utf-8") as handle:  # Never replaces an edited plan.
        json.dump(plan, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    for label, reason in skipped:
        print(report.printable(f"Left out  {label}: {reason}"))
    print(f"\nWrote {len(plan['checks'])} check(s) for {plan['target']} to {args.output}\n\nBefore you run it:\n"
          "  1. Correct \"allow\" for each check. The draft assumes only the owner has access.\n"
          "  2. Add \"markers\" where you can, for more reliable results.\n"
          "  3. Set \"authorized\" to true if you have permission to test this server.")
    return 0


def run_compare(argv):
    parser = argparse.ArgumentParser(prog="roleprobe compare", description="Show what changed between two --json results.")
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args(argv)
    (old_target, before), (new_target, after) = compare.load(args.before), compare.load(args.after)
    if old_target != new_target:
        print(report.printable(f"Note: the targets differ ({old_target} and {new_target})"), file=sys.stderr)
    changes = compare.compare(before, after)
    print(compare.as_text(changes))
    return compare.exit_code(changes)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    command = {"import": run_import, "compare": run_compare}.get(argv[0]) if argv else None
    try:
        return command(argv[1:]) if command else run_plan(argv)
    except (config.ConfigError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
