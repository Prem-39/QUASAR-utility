"""Report generation — JSON, CSV, and Markdown output."""

from __future__ import annotations

import csv
import io
import json
import logging
import pathlib
from typing import Optional

from blackduck_scanner.models import ScanResult, ServiceReport, Vulnerability, SEVERITY_ORDER

logger = logging.getLogger("quasar.report")


def _ensure_dir(path: pathlib.Path) -> None:
    """Create parent directories if they don't exist."""
    path.parent.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def generate_json(result: ScanResult, output_path: str) -> str:
    """Write the scan result to a JSON file. Returns the absolute path."""
    path = pathlib.Path(output_path)
    _ensure_dir(path)
    data = result.model_dump(mode="json")
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("JSON report written to %s", path.resolve())
    return str(path.resolve())


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

CSV_COLUMNS = [
    "component",
    "version",
    "group",
    "severity",
    "vulnerability_ids",
    "description",
    "dependency",
    "source",
]


def generate_csv(result: ScanResult, output_path: str) -> str:
    """Write the scan result to a CSV file with grouped service sections. Returns the absolute path."""
    path = pathlib.Path(output_path)
    _ensure_dir(path)

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")

    for svc in result.services:
        # Service title line
        buf.write(svc.service)
        buf.write("\n")

        # Column headers for this service
        writer.writerow(CSV_COLUMNS)

        # Data rows for this service
        for vuln in svc.vulnerabilities:
            row = [
                vuln.component,
                vuln.version,
                "; ".join(vuln.group),
                vuln.severity,
                "; ".join(vuln.vulnerability_ids),
                vuln.description[:500],
                vuln.dependency,
                vuln.source,
            ]
            writer.writerow(row)

        # Blank line after service section
        buf.write("\n")

    path.write_text(buf.getvalue(), encoding="utf-8-sig")
    logger.info("CSV report written to %s", path.resolve())
    return str(path.resolve())


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _severity_badge(severity: str) -> str:
    """Return a markdown-formatted severity badge."""
    icons = {
        "Critical": "🔴",
        "High": "🟠",
        "Medium": "🟡",
        "Low": "🟢",
        "Unknown": "⚪",
    }
    return f"{icons.get(severity, '⚪')} {severity}"


def _md_escape(text: str) -> str:
    """Escape pipe characters for Markdown tables."""
    return text.replace("|", "\\|").replace("\n", " ")


def generate_markdown(result: ScanResult, output_path: str) -> str:
    """Write the scan result to a Markdown report. Returns the absolute path."""
    path = pathlib.Path(output_path)
    _ensure_dir(path)

    lines: list[str] = []
    lines.append("# QUASAR — BlackDuck Vulnerability Report")
    lines.append("")
    lines.append(f"**Generated:** {result.generated_at}")
    lines.append(f"**Services Scanned:** {result.total_services}")
    lines.append(f"**Total Vulnerabilities:** {result.total_vulnerabilities}")
    lines.append("")

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| Service | Critical | High | Medium | Low | Total |")
    lines.append("|---------|----------|------|--------|-----|-------|")

    for svc in result.services:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for v in svc.vulnerabilities:
            if v.severity in counts:
                counts[v.severity] += 1
        total = len(svc.vulnerabilities)
        lines.append(
            f"| {_md_escape(svc.service)} "
            f"| {counts['Critical']} "
            f"| {counts['High']} "
            f"| {counts['Medium']} "
            f"| {counts['Low']} "
            f"| {total} |"
        )

    lines.append("")

    # Per-service detail tables
    for svc in result.services:
        lines.append(f"## {svc.service}")
        lines.append("")
        lines.append(f"**URL:** `{svc.url}`")
        if svc.error:
            lines.append(f"**Error:** {svc.error}")
        lines.append("")

        if not svc.vulnerabilities:
            lines.append("_No vulnerabilities found._")
            lines.append("")
            continue

        # Sort by severity
        sorted_vulns = sorted(
            svc.vulnerabilities,
            key=lambda v: SEVERITY_ORDER.get(v.severity.lower(), 99),
        )

        lines.append("| Severity | Component | Version | Vulnerability IDs | Group |")
        lines.append("|----------|-----------|---------|-------------------|-------|")

        for v in sorted_vulns:
            vid_str = ", ".join(v.vulnerability_ids) if v.vulnerability_ids else "—"
            group_str = ", ".join(v.group) if v.group else "—"
            lines.append(
                f"| {_severity_badge(v.severity)} "
                f"| {_md_escape(v.component)} "
                f"| {_md_escape(v.version)} "
                f"| {_md_escape(vid_str)} "
                f"| {_md_escape(group_str)} |"
            )

        lines.append("")

    content = "\n".join(lines)
    path.write_text(content, encoding="utf-8")
    logger.info("Markdown report written to %s", path.resolve())
    return str(path.resolve())


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------

def generate_all_reports(
    result: ScanResult,
    output_dir: str,
    base_name: str = "report",
    formats: Optional[list[str]] = None,
) -> dict[str, str]:
    """Generate reports in all requested formats. Returns map of format → file path."""
    if formats is None:
        formats = ["json", "csv", "md"]

    out = pathlib.Path(output_dir)
    paths: dict[str, str] = {}

    if "json" in formats:
        paths["json"] = generate_json(result, str(out / f"{base_name}.json"))
    if "csv" in formats:
        paths["csv"] = generate_csv(result, str(out / f"{base_name}.csv"))
    if "md" in formats or "markdown" in formats:
        paths["md"] = generate_markdown(result, str(out / f"{base_name}.md"))

    return paths
