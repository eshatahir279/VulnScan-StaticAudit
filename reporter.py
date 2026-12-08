"""Report formatters converting VulnScan-StaticAudit results into JSON and Markdown."""

import json
from pathlib import Path
from typing import Any, Dict, List


def to_json(report: Dict[str, Any], indent: int = 2) -> str:
    """Serialize a scan report dictionary into formatted JSON."""
    payload = {
        "tool": "VulnScan-StaticAudit",
        "target": report.get("target", ""),
        "summary": report.get("summary", {}),
        "findings": report.get("findings", []),
        "errors": report.get("errors", []),
    }
    return json.dumps(payload, indent=indent)


def to_markdown(report: Dict[str, Any]) -> str:
    """Render a scan report dictionary into a clean Markdown security audit report."""
    summary = report.get("summary", {})
    counts = summary.get("severity_counts", {})
    findings: List[Dict[str, Any]] = report.get("findings", [])
    errors: List[str] = report.get("errors", [])

    lines: List[str] = [
        "# VulnScan-StaticAudit Security Report",
        "",
        f"- **Target:** `{report.get('target', 'N/A')}`",
        f"- **Security Grade:** `{summary.get('grade', 'A')}`",
        f"- **Risk Score:** `{summary.get('risk_score', 0)} / 100`",
        f"- **Files Scanned:** `{summary.get('files_scanned', 0)}`",
        f"- **Lines Scanned:** `{summary.get('lines_scanned', 0)}`",
        f"- **Total Findings:** `{summary.get('total_findings', 0)}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| CRITICAL | {counts.get('CRITICAL', 0)} |",
        f"| HIGH | {counts.get('HIGH', 0)} |",
        f"| MEDIUM | {counts.get('MEDIUM', 0)} |",
        f"| LOW | {counts.get('LOW', 0)} |",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("No security vulnerabilities or hardcoded secrets were detected.")
        lines.append("")
    else:
        for index, finding in enumerate(findings, start=1):
            severity = finding.get("severity", "LOW")
            rule_id = finding.get("rule_id", "")
            cwe_id = finding.get("cwe_id", "")
            title = finding.get("title", "Security Finding")
            file_path = finding.get("file", "")
            line_num = finding.get("line", 1)
            snippet = finding.get("snippet", "")
            match_detail = finding.get("match_detail", "")
            description = finding.get("description", "")
            remediation = finding.get("remediation", "")

            lines.extend(
                [
                    f"### {index}. [{severity}] {title} (`{rule_id}` · `{cwe_id}`)",
                    "",
                    f"- **Location:** `{file_path}:{line_num}`",
                    f"- **Category:** {finding.get('category', 'Security')}",
                    f"- **Detection:** {match_detail}",
                ]
            )
            if "entropy" in finding:
                lines.append(f"- **Shannon Entropy:** `{finding['entropy']}` bits/char")
            lines.extend(
                [
                    "",
                    "```python",
                    snippet,
                    "```",
                    "",
                    f"**Impact:** {description}",
                    "",
                    f"**Remediation:** {remediation}",
                    "",
                ]
            )

    if errors:
        lines.extend(["## Parser Notices", ""])
        for err in errors:
            lines.append(f"- `{err}`")
        lines.append("")

    return "\n".join(lines)


def write_report(content: str, output_path: str) -> Path:
    """Write formatted report text to disk, creating parent directories if needed."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")
    return destination
