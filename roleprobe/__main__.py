import argparse
import sys
from pathlib import Path

from . import config, engine, report
from .client import Client


def main(argv=None):
    parser = argparse.ArgumentParser(prog="roleprobe", description="Test API access control using accounts you own.")
    parser.add_argument("plan", help="JSON test plan")
    parser.add_argument("--allow-writes", action="store_true", help="also run checks that change data")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    try:
        plan = config.load(args.plan)
        results = engine.run(plan, Client(plan.target, plan.rate), args.allow_writes)
        print(report.as_json(plan, results) if args.json else report.as_text(results))
        if args.html:
            Path(args.html).write_text(report.as_html(plan, results), encoding="utf-8")
    except (config.ConfigError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    if report.findings(results):
        return 1
    return 3 if any(r.verdict in ("review", "blocked") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
