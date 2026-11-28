"""Report formatters: table, markdown, JSON, SARIF, and HTML.

Every formatter reads an AuditReport and nothing else, so library users
get the same output the CLI produces:

    from mcp_audit import audit_server
    from mcp_audit.report import format_report

    report = audit_server(manifest)
    html = format_report(report, "html")
"""

from __future__ import annotations

import hashlib
import html
import json

from . import __version__, default_checks
from .core import AuditReport

_FORMATS = ("table", "json", "sarif", "markdown", "html")


def format_table(report: AuditReport) -> str:
    lines = [f"mcp-audit: {report.manifest_name} - {len(report.findings)} finding(s)"]
    counts = report.counts()
    lines.append("severity: " + ", ".join(f"{sev}={counts[sev]}" for sev in counts))
    lines.append("")
    if not report.findings:
        lines.append("No findings. Nice manifest.")
        return "\n".join(lines)
    for finding in report.findings:
        lines.append(f"[{finding.severity.upper():8}] {finding.target}")
        lines.append(f"           {finding.title} ({finding.check_id})")
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    lines = [f"# mcp-audit: {report.manifest_name}", ""]
    counts = report.counts()
    lines.append(" | ".join(f"{sev}: {counts[sev]}" for sev in counts))
    lines.append("")
    if not report.findings:
        lines.append("No findings.")
        return "\n".join(lines)
    for finding in report.findings:
        lines.append(f"## [{finding.severity}] {finding.title}")
        lines.append(f"Target: `{finding.target}` - check: `{finding.check_id}`")
        lines.append("")
        lines.append(finding.explanation)
        lines.append("")
        if finding.severity_rationale:
            lines.append(f"*Why {finding.severity}:* {finding.severity_rationale}")
            lines.append("")
        lines.append(f"**Fix:** {finding.remediation}")
        lines.append("")
    return "\n".join(lines)


_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

# GitHub code scanning reads this string score to rank alerts.
_SARIF_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}


def _sarif_level(severity: str) -> str:
    return _SARIF_LEVELS[severity]


def _sarif_fingerprint(check_id: str, target: str, title: str) -> str:
    """Stable partial fingerprint so code scanning can track one alert.

    The same check on the same target with the same title hashes the
    same way on every run, so GitHub can tell a still-open alert from
    a new one without any line numbers (a manifest has none).
    """
    digest = hashlib.sha256(f"{check_id}\n{target}\n{title}".encode()).hexdigest()
    return digest[:32]


def format_sarif(report: AuditReport) -> str:
    """Full SARIF 2.1.0 output for GitHub code scanning and other consumers.

    Rules carry the check description, the severity rationale as help
    text, a default level, and a security-severity score. Results carry
    a rule index, the remediation in the message and in properties, a
    logical location naming the manifest element, and a stable partial
    fingerprint. The scanned manifest is listed as the run artifact:
    targets like ``tool:run_shell`` are manifest elements, not files,
    so they live in logicalLocations, never dressed up as file paths.
    """
    checks = default_checks()
    rule_index = {check.id: i for i, check in enumerate(checks)}
    rules = []
    for check in checks:
        help_text = check.description
        if check.severity_rationale:
            help_text += f"\n\nWhy {check.default_severity}: {check.severity_rationale}"
        rules.append(
            {
                "id": check.id,
                "name": check.title,
                "shortDescription": {"text": check.description},
                "fullDescription": {"text": check.description},
                "help": {"text": help_text},
                "defaultConfiguration": {"level": _sarif_level(check.default_severity)},
                "properties": {
                    "tags": ["security", "mcp"],
                    "precision": "high",
                    "security-severity": _SARIF_SECURITY_SEVERITY[check.default_severity],
                },
            }
        )
    # A custom check passed to audit_server is not in the default rule
    # list. Give its findings a rule too, built from the first finding,
    # so every ruleId in the results resolves to a rule in the driver.
    for f in report.findings:
        if f.check_id not in rule_index:
            rule_index[f.check_id] = len(rules)
            rules.append(
                {
                    "id": f.check_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.title},
                    "help": {"text": f.explanation},
                    "defaultConfiguration": {"level": _sarif_level(f.severity)},
                    "properties": {
                        "tags": ["security", "mcp"],
                        "precision": "high",
                        "security-severity": _SARIF_SECURITY_SEVERITY[f.severity],
                    },
                }
            )
    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.check_id,
                "ruleIndex": rule_index.get(f.check_id, 0),
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title}: {f.explanation} Fix: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": {"uri": report.manifest_name}},
                        "logicalLocations": [{"name": f.target, "kind": "member"}],
                    }
                ],
                "partialFingerprints": {
                    "mcpAuditFinding/v1": _sarif_fingerprint(f.check_id, f.target, f.title)
                },
                "properties": {
                    "severity": f.severity,
                    "target": f.target,
                    "remediation": f.remediation,
                    "severity_rationale": f.severity_rationale,
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/anushamukka9/mcp-audit",
                        "rules": rules,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "artifacts": [{"location": {"uri": report.manifest_name}}],
                "results": results,
                "properties": {
                    "manifest": report.manifest_name,
                    "summary": report.counts(),
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2)


_SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#a16207",
    "low": "#166534",
}


def format_html(report: AuditReport) -> str:
    """Standalone HTML report: one self-contained page, no external assets."""
    counts = report.counts()
    summary = " ".join(f'<span class="pill {sev}">{sev}: {counts[sev]}</span>' for sev in counts)
    if report.findings:
        cards = []
        for finding in report.findings:
            color = _SEVERITY_COLORS[finding.severity]
            rationale = ""
            if finding.severity_rationale:
                rationale = (
                    "<p class='rationale'><strong>Why "
                    + html.escape(finding.severity)
                    + ":</strong> "
                    + html.escape(finding.severity_rationale)
                    + "</p>"
                )
            cards.append(
                "<div class='card'>"
                f"<div class='badge' style='background:{color}'>"
                + html.escape(finding.severity.upper())
                + "</div>"
                "<div class='body'>"
                f"<h2>{html.escape(finding.title)}</h2>"
                f"<p class='meta'>Target <code>{html.escape(finding.target)}</code> "
                f"- check <code>{html.escape(finding.check_id)}</code></p>"
                f"<p>{html.escape(finding.explanation)}</p>"
                + rationale
                + f"<p><strong>Fix:</strong> {html.escape(finding.remediation)}</p>"
                + "</div></div>"
            )
        findings_html = "\n".join(cards)
    else:
        findings_html = "<p class='clean'>No findings. Nice manifest.</p>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>mcp-audit: {html.escape(report.manifest_name)}</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 860px; margin: 2rem auto;
       padding: 0 1rem; color: #1f2937; }}
.pill {{ display: inline-block; padding: 0.2rem 0.7rem; border-radius: 999px;
        color: #fff; margin-right: 0.4rem; font-size: 0.85rem; }}
.pill.critical {{ background: #b91c1c; }} .pill.high {{ background: #c2410c; }}
.pill.medium {{ background: #a16207; }} .pill.low {{ background: #166534; }}
.card {{ display: flex; gap: 1rem; border: 1px solid #e5e7eb; border-radius: 8px;
        padding: 1rem; margin: 1rem 0; }}
.badge {{ color: #fff; font-weight: 700; font-size: 0.75rem; height: fit-content;
         padding: 0.25rem 0.5rem; border-radius: 4px; white-space: nowrap; }}
.body h2 {{ margin: 0 0 0.3rem; font-size: 1.05rem; }}
.meta {{ color: #6b7280; font-size: 0.85rem; }}
.rationale {{ background: #f9fafb; border-left: 3px solid #d1d5db;
             padding: 0.5rem 0.8rem; font-size: 0.9rem; }}
.clean {{ color: #166534; font-weight: 600; }}
code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 4px; }}
</style>
</head>
<body>
<h1>mcp-audit: {html.escape(report.manifest_name)}</h1>
<p>{summary}</p>
<p>{len(report.findings)} finding(s), generated by mcp-audit {html.escape(__version__)}</p>
{findings_html}
</body>
</html>
"""


def format_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


_FORMATTERS = {
    "table": format_table,
    "json": format_json,
    "sarif": format_sarif,
    "markdown": format_markdown,
    "html": format_html,
}


def format_report(report: AuditReport, format: str) -> str:
    """Render a report in one of: table, json, sarif, markdown, html."""
    try:
        return _FORMATTERS[format](report)
    except KeyError:
        raise ValueError(f"unknown format {format!r}; choose from {_FORMATS}") from None


__all__ = [
    "format_html",
    "format_json",
    "format_markdown",
    "format_report",
    "format_sarif",
    "format_table",
]
