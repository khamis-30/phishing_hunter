from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import report
from .demo import TARGET, DemoNetwork
from .domains import generate, normalise, registrable
from .net import Network
from .scan import hunt


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="phish-hunter", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="hunt for live lookalikes of a domain")
    scan.add_argument("domain")
    scan.add_argument("--own", action="append", default=[], metavar="DOMAIN",
                      help="another domain the brand owns (repeatable)")
    scan.add_argument("--no-ct", action="store_true", help="skip certificate logs")
    scan.add_argument("--no-fetch", action="store_true", help="do not visit any page")
    scan.add_argument("--limit", type=int, default=0, help="check only the first N generated names")
    scan.add_argument("--compare", type=Path, metavar="OLD.json",
                      help="mark sites that were not in an earlier JSON report")
    demo = commands.add_parser("demo", help="run against made-up sites, with no network")
    for sub in (scan, demo):
        sub.add_argument("--html", type=Path)
        sub.add_argument("--json", type=Path)
    names = commands.add_parser("names", help="only list the generated lookalike names")
    names.add_argument("domain")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "names":
            for name, trick in generate(registrable(normalise(args.domain))).items():
                print(f"{name}\t{trick}")
            return 0
        log = lambda message: print(f"... {message}", file=sys.stderr)
        if args.command == "demo":
            result = hunt(TARGET, DemoNetwork(), log=log)
        else:
            previous = json.loads(args.compare.read_text("utf-8")) if args.compare else None
            result = hunt(args.domain, Network(), use_ct=not args.no_ct, fetch=not args.no_fetch,
                          limit=args.limit, owned=tuple(args.own), log=log)
            if previous is not None:
                log(f"{report.mark_new(result, previous)} new since the earlier report")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(report.as_text(result))
    for path, render in ((args.html, report.as_html), (args.json, report.as_json)):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render(result), "utf-8")
            print(f"saved {path}")
    return 0
