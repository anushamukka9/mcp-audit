"""Flags localhost MCP servers in a client config with no authentication.

A server listening on localhost feels private. It is not, quite: any
process running as your user can call it, and a web page in your
browser can reach loopback addresses too (the localhost and DNS
rebinding problem). When that server also has no authentication, the
only thing standing between it and everything else on the machine is
the assumption that everything on the machine is friendly. These are
the shadow servers of a developer machine: usually a dev instance
started weeks ago, never inventoried, still answering.

This check reads the config, not the network: "reachable" here means
the config points the client at a loopback URL, and no probe is made.
Use ``mcp-audit live`` when you want to know what a running server
actually answers.

It overlaps ``config_unauthenticated_http`` on purpose and rates the
same entry differently: that check treats localhost as a medium
hygiene nudge, this one treats a no-auth loopback endpoint as a high
reachability finding, because the callers are not just your client.
Disable either one in a policy file if your team only wants one view.

Fires at high for loopback (localhost, 127.0.0.1, ::1) HTTP/SSE
entries with no Authorization or API-key header. Reads
``manifest["client_servers"]``; silent on ordinary server manifests.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..core import Finding
from .base import Check

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _host_of(url: str) -> str:
    # urlparse, not string splits: a bracketed IPv6 host like [::1]
    # falls apart under split(":") and the check would stay silent.
    return (urlparse(url).hostname or "").lower()


def _has_auth(headers: dict) -> bool:
    lowered = {str(k).lower() for k in headers}
    return "authorization" in lowered or "x-api-key" in lowered


class ConfigShadowLocalhostCheck(Check):
    id = "config_shadow_localhost"
    title = "Localhost MCP server with no authentication"
    description = (
        "A client config entry points at a loopback MCP server and "
        "sets no auth header. Any process on the machine, and web "
        "pages that can reach loopback, can call a server like that."
    )
    default_severity = "high"
    severity_rationale = (
        "High because loopback is a shared surface, not a private one: "
        "every local process and some browser pages can reach it, and "
        "with no auth there is nothing to refuse them. These servers "
        "are also the ones nobody inventories."
    )

    def run(self, manifest: dict) -> list[Finding]:
        findings: list[Finding] = []
        for server in manifest.get("client_servers", []) or []:
            if server.get("transport") not in ("http", "sse"):
                continue
            url = str(server.get("url", "") or "")
            if not url or _host_of(url) not in _LOOPBACK_HOSTS:
                continue
            if _has_auth(server.get("headers", {}) or {}):
                continue
            name = server.get("name", "?")
            source = server.get("source", "config")
            findings.append(
                self.finding(
                    target=f"server:{name}",
                    title=f"'{name}' is a localhost server with no auth",
                    explanation=(
                        f"The {source} config entry '{name}' points at "
                        f"{url} and sets no Authorization header. That "
                        "server answers any process running as you, and "
                        "loopback endpoints can also be reached from web "
                        "pages in your browser. Servers like this are "
                        "usually dev instances that outlived the task "
                        "they were started for, which is why they rarely "
                        "appear in any inventory."
                    ),
                    remediation=(
                        "If the server is still needed, give it an auth "
                        "token and put the header in the config entry. "
                        "If it is a leftover, remove the entry and stop "
                        "the server. Either way, list it in the team "
                        "allowlist so it stops being a shadow."
                    ),
                    severity="high",
                )
            )
        return findings
