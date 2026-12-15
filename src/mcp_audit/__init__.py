"""mcp-audit: security auditing for MCP servers.

Point it at a server manifest (the tools, resources, and prompts your MCP
server exposes) and it flags the security issues it can see statically:
injected instructions in descriptions, overly broad tools, dangerous tool
pairs, exposed secrets, and more. Deterministic, no model calls.

Quickstart:
    from mcp_audit import audit_server

    report = audit_server(manifest)
    for finding in report.findings:
        print(finding.severity, finding.target, finding.title)

    # or from the command line:
    # mcp-audit scan manifest.json
"""

from .allowlist import AllowlistEntry, TeamAllowlist, load_allowlist
from .checks import Check, check_by_id, default_checks
from .core import (
    CRITICAL,
    HIGH,
    LOW,
    MEDIUM,
    SEVERITIES,
    AuditReport,
    Finding,
)
from .cve_feed import CveEntry, CveFeed, load_feed
from .oauth_posture import OAuthPosture, assess_posture, load_metadata_file
from .policy import AuditPolicy

__version__ = "0.11.0"


def audit_server(
    manifest: dict,
    checks: list[Check] | None = None,
    policy: AuditPolicy | None = None,
) -> AuditReport:
    """Audit one MCP server manifest. Returns an AuditReport.

    Pass a custom check list to run a subset, and an AuditPolicy to have
    disabled checks and allowlists applied before you read the findings.
    With a policy, report.findings only contains the active findings.
    """
    policy = policy or AuditPolicy()
    name = (manifest.get("server", {}) or {}).get("name", "manifest")
    findings: list[Finding] = []
    for check in checks or default_checks():
        if not policy.check_enabled(check.id):
            continue
        for finding in check.run(manifest):
            if not policy.target_allowed(finding.check_id, finding.target):
                finding.severity = policy.severity_for(finding.check_id, finding.severity)
                findings.append(finding)
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.check_id, f.target))
    return AuditReport(manifest_name=name, findings=findings)


__all__ = [
    "AllowlistEntry",
    "AuditPolicy",
    "CveEntry",
    "CveFeed",
    "OAuthPosture",
    "TeamAllowlist",
    "AuditReport",
    "CRITICAL",
    "Check",
    "Finding",
    "HIGH",
    "LOW",
    "MEDIUM",
    "SEVERITIES",
    "assess_posture",
    "audit_server",
    "load_allowlist",
    "load_feed",
    "load_metadata_file",
    "check_by_id",
    "default_checks",
]
