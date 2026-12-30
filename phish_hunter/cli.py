"""Find lookalike domains and score how likely each is to be phishing."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, report
from .compare import CHANGES, compare_reports
from .demo import TARGET, DemoNetwork
from .domains import LURE_WORDS, SWAP_TLDS, TECHNIQUES, GeneratorConfig, brand_domain, generate_candidates
from .net import Network
from .scan import hunt
from .score import ScoringConfig


def _list(value: str) -> tuple[str, ...]:
    return tuple(part.strip().lstrip(".").lower() for part in value.split(",") if part.strip())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="phish-hunter", description=__doc__)
    parser.add_argument("--version", action="version", version=f"phish-hunter {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="hunt for live lookalikes of a domain")
    scan.add_argument("domain")
    scan.add_argument("--own", action="append", default=[], metavar="DOMAIN",
                      help="another domain the brand owns (repeatable)")
    scan.add_argument("--no-ct", action="store_true", help="skip certificate logs")
    scan.add_argument("--no-fetch", action="store_true", help="do not visit any page")
    scan.add_argument("--compare", type=Path, metavar="OLD.json",
                      help="mark sites that were not in an earlier JSON report, and list what changed")
    scan.add_argument("--scoring", type=Path, metavar="FILE.json", help="override scoring weights")
    demo = commands.add_parser("demo", help="run against made-up sites, with no network")
    for sub in (scan, demo):
        sub.add_argument("--html", type=Path)
        sub.add_argument("--json", type=Path)
        sub.add_argument("--pdf", type=Path, help="needs: pip install 'phish-hunter[pdf]'")
    names = commands.add_parser("names", help="only list the generated lookalike names")
    names.add_argument("domain")
    for sub in (scan, names):
        sub.add_argument("--limit", type=int, default=0, help="use only the first N generated names")
        sub.add_argument("--techniques", type=_list, metavar="A,B",
                         help=f"only these techniques: {', '.join(TECHNIQUES)}")
        sub.add_argument("--tlds", type=_list, metavar="A,B", help="endings to try instead of the usual ones")
        sub.add_argument("--words", type=_list, metavar="A,B", help="extra lure words, such as product names")
    return parser


def _generator(args) -> GeneratorConfig:
    return GeneratorConfig(frozenset(args.techniques or TECHNIQUES), args.tlds or tuple(SWAP_TLDS),
                           tuple(dict.fromkeys([*LURE_WORDS, *(args.words or ())])), max(args.limit, 0))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # A Windows console may not be able to print a Cyrillic lookalike. Do not crash over it.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = _parser().parse_args(argv)

    def log(message: str) -> None:
        print(f"... {message}", file=sys.stderr)

    changes = None
    try:
        if args.command == "names":
            for c in generate_candidates(brand_domain(args.domain), _generator(args)):
                print(f"{c.domain}\t{c.family}\t{c.detail}")
            return 0
        if args.pdf:
            try:
                from .report_pdf import render_pdf
            except ImportError as exc:
                raise ValueError("--pdf needs one more package: pip install \"phish-hunter[pdf]\"") from exc
        if args.command == "demo":
            result = hunt(TARGET, DemoNetwork(), log=log)
        else:
            previous = json.loads(args.compare.read_text("utf-8")) if args.compare else None
            scoring = ScoringConfig.load(args.scoring) if args.scoring else ScoringConfig()
            net = Network(virustotal_key=os.environ.get("VIRUSTOTAL_API_KEY", ""))
            result = hunt(args.domain, net, use_ct=not args.no_ct, fetch=not args.no_fetch,
                          generator=_generator(args), owned=tuple(args.own), scoring=scoring, log=log,
                          known=[f["domain"] for f in previous["findings"]] if previous else ())
            if previous is not None:
                log(f"{report.mark_new(result, previous)} new since the earlier report")
                changes = compare_reports(previous, report.as_dict(result))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
    print(report.as_text(result))
    if changes:
        print("\nChanges since the earlier report:")
        for kind, label in CHANGES.items():
            names = [c["domain"] for c in changes["changes"] if c["change"] == kind]
            if names:
                print(f"  {label}: {', '.join(report.defang(n) for n in names[:10])}"
                      + (f" and {len(names) - 10} more" if len(names) > 10 else ""))
        if not changes["changes"]:
            print("  none")
    data = report.as_dict(result)
    outputs = [(args.html, lambda: report.as_html(result).encode()),
               (args.json, lambda: report.as_json(result).encode())]
    if args.pdf:
        outputs.append((args.pdf, lambda: render_pdf(data)))
    for path, render in outputs:
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(render())
            print(f"saved {path}")
    return 0
