"""Flags weak OAuth posture on remote MCP servers in client configs.

Reads ``manifest["client_servers"]`` plus ``manifest["oauth_metadata"]``,
a mapping of server names to saved copies of the servers' OAuth
discovery documents (RFC 9728 Protected Resource Metadata and RFC 8414
Authorization Server Metadata). See ``mcp_audit.oauth_posture`` for the
full model.

The check is report-only and offline: it never fetches a discovery
document and never probes a server. It stays silent unless the
manifest carries an ``oauth_metadata`` key at all, so ordinary
scan-config runs are unchanged; passing ``--oauth-metadata`` is the
opt-in. Once opted in, a remote entry with no metadata copy and no
auth header is reported as unauthenticated, because that absence is
exactly the signal the user asked to see.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..core import Finding
from ..oauth_posture import assess_posture
from .base import Check

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigOAuthPostureCheck(Check):
    id = "config_oauth_posture"
    title = "Remote MCP server with weak OAuth posture"
    description = (
        "A remote client config entry whose supplied OAuth discovery "
        "metadata shows no authorization server advertised, no PKCE "
        "S256 offered, or no authentication signal at all."
    )
    default_severity = "high"
    severity_rationale = (
        "High when a non-loopback remote server advertises no "
        "authorization server or offers no PKCE S256, because OAuth "
        "2.1 with S256 is the MCP authorization baseline and anything "
        "below it is the posture most remote servers are shipped with. "
        "Medium for loopback entries and for advertised-but-unverified "
        "posture, where the gap is in the evidence rather than the setup."
    )

    def run(self, manifest: dict) -> list[Finding]:
        if "oauth_metadata" not in manifest:
            return []
        metadata = manifest.get("oauth_metadata") or {}
        findings: list[Finding] = []
        for server in manifest.get("client_servers", []) or []:
            if server.get("transport") not in ("http", "sse"):
                continue
            name = str(server.get("name", "?"))
            entry = metadata.get(name, {}) or {}
            posture = assess_posture(
                server,
                protected_resource=entry.get("protected_resource"),
                authorization_server=entry.get("authorization_server"),
            )
            url = posture.url
            loopback = (urlparse(url).hostname or "").lower() in _LOOPBACK_HOSTS
            remote_severity = "medium" if loopback else "high"
            if posture.unauthenticated:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' has no auth header and no OAuth metadata on file",
                        explanation=(
                            f"The config entry '{name}' points at {url} with no "
                            "Authorization header, and no Protected Resource or "
                            "Authorization Server metadata copy was supplied for "
                            "it, so there is no OAuth signal to check. On the "
                            "evidence supplied, this server reads as "
                            "unauthenticated."
                        ),
                        remediation=(
                            "Save the server's /.well-known/oauth-protected-resource "
                            "document (and its authorization server metadata) and "
                            "pass them with --oauth-metadata, or add an "
                            "Authorization header if the server uses static "
                            "credentials by design."
                        ),
                        severity=remote_severity,
                    )
                )
                continue
            if "no_authorization_server_advertised" in posture.problems:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' advertises no authorization server",
                        explanation=(
                            f"The Protected Resource Metadata supplied for '{name}' "
                            "lists no authorization_servers, so a client has "
                            "nowhere to run an OAuth flow against. That is the "
                            "common case today: most remote MCP servers skip "
                            "OAuth 2.1 entirely."
                        ),
                        remediation=(
                            "Ask the server operator to publish Protected "
                            "Resource Metadata naming an authorization server, "
                            "or treat the server as unauthenticated until it does."
                        ),
                        severity=remote_severity,
                    )
                )
            if "pkce_s256_not_offered" in posture.problems:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' authorization server does not offer PKCE S256",
                        explanation=(
                            f"The Authorization Server Metadata supplied for "
                            f"'{name}' lists code_challenge_methods_supported as "
                            f"{posture.code_challenge_methods or 'empty'}, with no "
                            "S256. OAuth 2.1 and the MCP authorization spec "
                            "require S256; plain-only or absent PKCE leaves the "
                            "authorization code open to interception."
                        ),
                        remediation=(
                            "Use an authorization server that offers S256, and "
                            "refuse to run an authorization-code flow against "
                            "one that does not."
                        ),
                        severity=remote_severity,
                    )
                )
            if "authorization_code_grant_not_offered" in posture.problems:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' authorization server offers no authorization_code grant",
                        explanation=(
                            f"The Authorization Server Metadata supplied for "
                            f"'{name}' lists grant_types_supported as "
                            f"{posture.grant_types}, without authorization_code. "
                            "An MCP client has no interactive flow to run "
                            "against that list."
                        ),
                        remediation=(
                            "Confirm the grant list with the operator; if it is "
                            "accurate, this server cannot be used with an "
                            "OAuth MCP client."
                        ),
                        severity="medium",
                    )
                )
            if "resource_host_mismatch" in posture.problems:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' OAuth resource names a different host than the config URL",
                        explanation=(
                            f"The Protected Resource Metadata supplied for "
                            f"'{name}' names resource {posture.resource}, whose "
                            f"host differs from the config URL {url}. A token "
                            "issued for one host should not be presented to another."
                        ),
                        remediation=(
                            "Check which URL is correct before connecting; a "
                            "mismatch can be a stale copy, a moved server, or "
                            "a config pointing somewhere the metadata never named."
                        ),
                        severity="medium",
                    )
                )
            if (
                posture.authorization_server_advertised
                and not posture.authorization_server_supplied
                and posture.protected_resource_supplied
            ):
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' advertises an authorization server, PKCE unverified",
                        explanation=(
                            f"The Protected Resource Metadata supplied for "
                            f"'{name}' advertises "
                            f"{', '.join(posture.authorization_servers)}, but no "
                            "Authorization Server Metadata copy was supplied, so "
                            "whether PKCE S256 is offered cannot be checked "
                            "from the evidence on file."
                        ),
                        remediation=(
                            "Save the authorization server's "
                            "/.well-known/oauth-authorization-server document "
                            "and add it to the metadata file, then re-run."
                        ),
                        severity="medium",
                    )
                )
            if "static_credential_only" in posture.problems:
                findings.append(
                    self.finding(
                        target=f"server:{name}",
                        title=f"'{name}' relies on a static credential, no OAuth metadata on file",
                        explanation=(
                            f"The config entry '{name}' carries an Authorization "
                            "header and no OAuth metadata copy was supplied. A "
                            "static credential is not OAuth: there is no "
                            "discovery, no PKCE, and no expiry story this "
                            "check can see."
                        ),
                        remediation=(
                            "If the server supports OAuth, prefer the flow and "
                            "file its metadata. If static credentials are the "
                            "design, note that where the config is reviewed "
                            "so the absence reads as deliberate."
                        ),
                        severity="low",
                    )
                )
        return findings
