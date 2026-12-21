"""Command-line entry point for iamlens."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from .config import PolicyError, guess_kind, load_document
from .findings import Finding, Severity, sort_findings
from .rules import run_rules
from .statements import parse_policy

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


@dataclass(frozen=True)
class Result:
    path: str
    kind: str
    findings: list[Finding]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iamlens",
        description=(
            "Report over-broad grants in AWS IAM policy JSON files. Static only: "
            "no AWS credentials, no API calls."
        ),
    )
    parser.add_argument("paths", nargs="*", help="policy JSON files to check")
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="hide findings below this severity (default: low)",
    )
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when any finding is reported",
    )
    return parser


def analyse(path: Path, minimum: Severity) -> Result:
    document = load_document(path)
    statements = parse_policy(document)
    findings = [
        finding
        for finding in sort_findings(run_rules(statements))
        if finding.severity.rank <= minimum.rank
    ]
    return Result(path=str(path), kind=guess_kind(document), findings=findings)


def render_text(results: list[Result]) -> str:
    lines: list[str] = []
    for result in results:
        if not result.findings:
            lines.append(f"{result.path}: no findings ({result.kind} policy)")
            continue
        counts: dict[str, int] = {}
        for finding in result.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        summary = ", ".join(
            f"{count} {name}" for name, count in sorted(counts.items(), key=lambda kv: -kv[1])
        )
        lines.append(f"{result.path}: {len(result.findings)} finding(s) ({summary})")
        for finding in result.findings:
            lines.append("  " + finding.format(result.path).split(": ", 1)[1])
            lines.append(f"    advice: {finding.advice}")
    return "\n".join(lines)


def render_json(results: list[Result]) -> str:
    payload = [
        {
            "path": result.path,
            "kind": result.kind,
            "findings": [finding.as_dict() for finding in result.findings],
        }
        for result in results
    ]
    return json.dumps(payload, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths:
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    minimum = Severity(args.min_severity)
    results: list[Result] = []
    failed = False
    for name in args.paths:
        try:
            results.append(analyse(Path(name), minimum))
        except PolicyError as exc:
            print(f"iamlens: {exc}", file=sys.stderr)
            failed = True

    if results:
        printer = render_json if args.json else render_text
        print(printer(results))

    if failed:
        return EXIT_USAGE
    if args.strict and any(result.findings for result in results):
        return EXIT_FINDINGS
    return EXIT_OK
