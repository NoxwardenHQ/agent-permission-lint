"""Command-line interface.

Exit codes:
  0  no finding at or above the --fail-on severity
  1  at least one finding at or above the --fail-on severity
  2  usage error, or an input could not be read or parsed
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .checks import run_all
from .loader import discover, load_file
from .model import SEVERITY_RANK
from .report import render_json, render_sarif, render_text
from .rules import RULES, RULES_BY_ID

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-permission-lint",
        description=(
            "Static linter for AI-agent tool configurations (MCP server configs and tool manifests). "
            "Reports excessive agency and supply-chain risks."
        ),
    )
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="files or directories to scan (directories are walked for known file names)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="output format (default: text)")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "none"), default="low",
                        help="exit with 1 if a finding of this severity or higher exists (default: low)")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE_IDS",
                        help="comma-separated rule IDs to skip, e.g. APL002,APL014 (repeatable)")
    parser.add_argument("--min-severity", choices=("low", "medium", "high"), default="low",
                        help="do not report findings below this severity (default: low)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of standard output")
    parser.add_argument("--no-fix", action="store_true", help="text format: omit the fix line under each finding")
    parser.add_argument("--list-rules", action="store_true", help="list rules and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _list_rules() -> str:
    lines = []
    for rule in RULES:
        legacy = f"; 2025: {', '.join(rule.legacy_frameworks)}" if rule.legacy_frameworks else ""
        lines.append(f"{rule.id}  {rule.severity:6}  {rule.title}  [{', '.join(rule.frameworks)}{legacy}]")
    return "\n".join(lines) + "\n"


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        sys.stdout.write(_list_rules())
        return EXIT_OK
    if not args.paths:
        parser.print_usage(sys.stderr)
        sys.stderr.write("agent-permission-lint: error: at least one PATH is required\n")
        return EXIT_ERROR

    ignored = {part.strip().upper() for item in args.ignore for part in item.split(",") if part.strip()}
    unknown = sorted(r for r in ignored if r not in RULES_BY_ID)
    if unknown:
        sys.stderr.write(f"agent-permission-lint: error: unknown rule id(s): {', '.join(unknown)}\n")
        return EXIT_ERROR

    files, errors = discover(args.paths)
    sources = []
    for path, explicit in files:
        source, error = load_file(path, explicit)
        if error:
            errors.append(error)
        if source:
            sources.append(source)

    min_rank = SEVERITY_RANK[args.min_severity]
    findings = [
        f for f in run_all(sources)
        if f.rule_id not in ignored and SEVERITY_RANK[RULES_BY_ID[f.rule_id].severity] >= min_rank
    ]

    if args.format == "json":
        output = render_json(findings, errors, len(sources))
    elif args.format == "sarif":
        output = render_sarif(findings, errors, len(sources))
    else:
        output = render_text(findings, errors, len(sources), verbose_fix=not args.no_fix)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(output)
        except OSError as exc:
            sys.stderr.write(f"agent-permission-lint: error: cannot write {args.output}: {exc.strerror or exc}\n")
            return EXIT_ERROR
    else:
        sys.stdout.write(output)

    if args.format != "text" or args.output:
        for e in errors:
            sys.stderr.write(f"{e.path}:{e.line}:{e.col}: error: {e.message}\n")

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[RULES_BY_ID[f.rule_id].severity] >= threshold for f in findings):
            return EXIT_FINDINGS
    if errors:
        return EXIT_ERROR
    return EXIT_OK
