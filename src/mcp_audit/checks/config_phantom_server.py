"""Flags MCP servers in a client config that are not on the team allowlist.

A config can gain a server without anyone deciding that: an installer
adds one, a tutorial gets pasted in, a tool update edits the file (the
November 2026 Postman incident rewrote agent configs and registered a
remote endpoint this way). Diffing the config against the list of
servers the team actually approved turns that silent gain into a
finding.

Fires when a team allowlist is supplied (``manifest["team_allowlist"]``,
built by ``mcp_audit.client_config`` from ``--allowlist``) and a config
entry is either absent from the list, or present by name but pointing
at a different URL or command than the list pins for that name. Silent
when no allowlist is supplied: without a list there is no approved set
to diff against, and flagging every server would be noise.

Reads ``manifest["client_servers"]``; silent on ordinary server
manifests.
"""

from __future__ import annotations

from ..allowlist import TeamAllowlist
from ..core import Finding
from .base import Check


class ConfigPhantomServerCheck(Check):
    id = "config_phantom_server"
    title = "MCP server in config but not on the team allowlist"
    description = (
        "A client config entry names a server the team allowlist does "
        "not approve, or an approved name points at a URL or command "
        "the allowlist does not pin for it."
    )
    default_severity = "high"
    severity_rationale = (
        "High because an unapproved server runs with the client's "
        "privileges on every launch, and nobody reviewed what it is. "
        "It is a diff against a list the team wrote, not a guess about "
        "the server itself."
    )

    def run(self, manifest: dict) -> list[Finding]:
        raw = manifest.get("team_allowlist")
        if not raw:
            return []
        allowlist = TeamAllowlist.from_dict(raw)
        findings: list[Finding] = []
        for server in manifest.get("client_servers", []) or []:
            name = str(server.get("name", "?"))
            source = server.get("source", "config")
            mismatch = allowlist.mismatch(server)
            if name in allowlist and mismatch is None:
                continue
            if mismatch is not None:
                title = f"'{name}' is allowlisted but points somewhere else"
                explanation = (
                    f"The {source} config entry '{name}' is on the team "
                    f"allowlist, but {mismatch}. A known name at a new "
                    "endpoint is how a trusted entry gets swapped without "
                    "the name ever changing."
                )
            else:
                where = server.get("url") or server.get("command") or server.get("transport", "?")
                title = f"'{name}' is not on the team allowlist"
                explanation = (
                    f"The {source} config entry '{name}' ({where}) does "
                    "not appear in the team allowlist. It may be a leftover "
                    "experiment or a paste from a tutorial, or it may have "
                    "been added by a tool update. Either way nobody on the "
                    "team approved it, and the client will launch or "
                    "connect to it on every start."
                )
            findings.append(
                self.finding(
                    target=f"server:{name}",
                    title=title,
                    explanation=explanation,
                    remediation=(
                        "Remove the entry, or add it to the team allowlist "
                        "after a review of what it runs and where it "
                        "connects. If the name is right but the endpoint "
                        "moved on purpose, update the pin in the allowlist."
                    ),
                    severity="high",
                )
            )
        return findings
