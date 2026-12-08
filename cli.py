"""Command-line interface for VulnScan-StaticAudit static security scanning."""

import argparse
import sys
from typing import List, Optional

from reporter import to_json, to_markdown, write_report
from rules import SEVERITY_ORDER
from scanner import scan_paths


ANSI_COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[93m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[96m",
    "PASS": "\033[92m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for VulnScan-StaticAudit."""
    parser = argparse.ArgumentParser(
        prog="vulnscan",
        description=(
            "VulnScan-StaticAudit: Static security code and secret scanner "
            "using Python AST analysis, regex signatures, and Shannon entropy."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="File(s) or directory(ies) to scan (default: current directory).",
    )
    parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="LOW",
        help="Minimum severity level to report (default: LOW).",
    )
    parser.add_argument(
        "--json-out",
        metavar="PATH",
        help="Write structured JSON audit report to PATH.",
    )
    parser.add_argument(
        "--md-out",
        metavar="PATH",
        help="Write formatted Markdown audit report to PATH.",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 1 when HIGH or CRITICAL findings are detected.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in terminal summaries.",
    )
    return parser


def _paint(text: str, tone: str, use_color: bool) -> str:
    if not use_color:
        return text
    code = ANSI_COLORS.get(tone, "")
    return f"{code}{text}{ANSI_COLORS['RESET']}" if code else text


def _print_terminal_summary(report: dict, use_color: bool) -> None:
    summary = report["summary"]
    counts = summary["severity_counts"]
    findings = report["findings"]

    print(_paint("VulnScan-StaticAudit Report", "BOLD", use_color))
    print(f"Target        : {report['target']}")
    print(f"Files Scanned : {summary['files_scanned']} ({summary['lines_scanned']} lines)")
    grade_tone = "PASS" if summary["grade"] == "A" else ("CRITICAL" if summary["grade"] in {"D", "F"} else "HIGH")
    print(
        f"Security Grade: {_paint(summary['grade'], grade_tone, use_color)} "
        f"(Risk Score: {summary['risk_score']}/100)"
    )
    print(
        "Findings      : "
        f"CRITICAL={counts['CRITICAL']}  "
        f"HIGH={counts['HIGH']}  "
        f"MEDIUM={counts['MEDIUM']}  "
        f"LOW={counts['LOW']}"
    )
    print("-" * 72)

    if not findings:
        print(_paint("PASS: No security vulnerabilities or hardcoded secrets detected.", "PASS", use_color))
    else:
        for finding in findings:
            sev = finding["severity"]
            badge = _paint(f"[{sev}]", sev, use_color)
            print(
                f"{badge} {finding['rule_id']} ({finding['cwe_id']}) "
                f"{finding['file']}:{finding['line']} - {finding['title']}"
            )
            print(f"  Detail : {finding['match_detail']}")
            print(f"  Snippet: {finding['snippet'].strip()}")
            print(f"  Fix    : {finding['remediation']}")
            print()

    if report.get("errors"):
        print("Parser notices:")
        for err in report["errors"]:
            print(f"  - {err}")


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = sys.stdout.isatty() and not args.no_color

    try:
        report = scan_paths(args.targets, min_severity=args.min_severity)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    _print_terminal_summary(report, use_color=use_color)

    if args.json_out:
        out_path = write_report(to_json(report), args.json_out)
        print(f"JSON report written to {out_path}")

    if args.md_out:
        out_path = write_report(to_markdown(report), args.md_out)
        print(f"Markdown report written to {out_path}")

    if args.fail_on_high:
        has_high_or_critical = any(
            SEVERITY_ORDER.get(item["severity"], 0) >= SEVERITY_ORDER["HIGH"]
            for item in report["findings"]
        )
        if has_high_or_critical:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
