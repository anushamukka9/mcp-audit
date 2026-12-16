"""OAuth posture for remote MCP servers, from supplied metadata only.

The MCP authorization spec builds on OAuth 2.1. A remote server is
supposed to publish two discovery documents:

- Protected Resource Metadata (RFC 9728), normally at
  ``/.well-known/oauth-protected-resource``: it names the resource and
  the authorization servers that protect it.
- Authorization Server Metadata (RFC 8414), normally at
  ``/.well-known/oauth-authorization-server`` on the authorization
  server: it names the endpoints and, the part this module cares
  about, ``code_challenge_methods_supported``. OAuth 2.1 and the MCP
  spec both require PKCE with S256, so S256 has to be on that list.

Only a small share of public MCP servers implement OAuth 2.1 at all,
which is why a posture read is useful before a client is pointed at a
remote server.

What this module does: it reads copies of those two documents that
you supply, plus the client config entry they belong to, and reports
the posture: is an authorization server advertised, is PKCE S256
offered, or does the entry look unauthenticated.

What it never does: it never fetches anything. No probing, no
discovery requests, no network calls of any kind. If you did not save
a copy of a server's metadata, this module reports that plainly
instead of going to get one. Probing a server you do not own to grade
its OAuth setup is not this tool's job, and a saved copy is also the
only version you can diff or file with a review later.

A static Authorization header in the config is reported as what it
is: a static credential, not OAuth. It may work fine, but it has no
discovery, no PKCE, and no expiry story that this check can see.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


@dataclass
class OAuthPosture:
    """The OAuth posture of one remote server entry."""

    server: str
    url: str
    has_static_auth_header: bool = False
    protected_resource_supplied: bool = False
    authorization_server_supplied: bool = False
    authorization_servers: list[str] = field(default_factory=list)
    resource: str = ""
    code_challenge_methods: list[str] = field(default_factory=list)
    grant_types: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def authorization_server_advertised(self) -> bool:
        return bool(self.authorization_servers)

    @property
    def pkce_s256_offered(self) -> bool:
        return "S256" in self.code_challenge_methods

    @property
    def unauthenticated(self) -> bool:
        """No static header, and no OAuth metadata supplied at all."""
        return (
            not self.has_static_auth_header
            and not self.protected_resource_supplied
            and not self.authorization_server_supplied
        )

    @property
    def verdict(self) -> str:
        if self.pkce_s256_offered and self.authorization_server_advertised:
            return "oauth_with_pkce_s256"
        if self.unauthenticated:
            return "unauthenticated"
        if self.authorization_server_supplied and not self.pkce_s256_offered:
            return "oauth_without_pkce_s256"
        if self.authorization_server_advertised:
            return "oauth_advertised_unverified_pkce"
        if self.has_static_auth_header:
            return "static_credential_only"
        return "no_oauth_signal"

    def to_dict(self) -> dict:
        return {
            "server": self.server,
            "url": self.url,
            "verdict": self.verdict,
            "has_static_auth_header": self.has_static_auth_header,
            "authorization_server_advertised": self.authorization_server_advertised,
            "authorization_servers": self.authorization_servers,
            "pkce_s256_offered": self.pkce_s256_offered,
            "code_challenge_methods": self.code_challenge_methods,
            "grant_types": self.grant_types,
            "scopes": self.scopes,
            "resource": self.resource,
            "problems": self.problems,
        }


def _string_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _has_auth_header(headers: dict) -> bool:
    lowered = {str(k).lower() for k in headers or {}}
    return "authorization" in lowered or "x-api-key" in lowered


def assess_posture(
    server: dict,
    protected_resource: dict | None = None,
    authorization_server: dict | None = None,
) -> OAuthPosture:
    """Assess one normalized remote server entry against supplied metadata.

    ``server`` is a normalized client-config entry (see
    ``mcp_audit.client_config.normalize_servers``). ``protected_resource``
    and ``authorization_server`` are parsed copies of the two discovery
    documents, or None when you do not have a copy. Nothing is fetched.
    """
    name = str(server.get("name", "?"))
    url = str(server.get("url", "") or "")
    posture = OAuthPosture(
        server=name,
        url=url,
        has_static_auth_header=_has_auth_header(server.get("headers", {}) or {}),
        protected_resource_supplied=protected_resource is not None,
        authorization_server_supplied=authorization_server is not None,
    )
    if protected_resource is not None:
        posture.authorization_servers = _string_list(
            protected_resource.get("authorization_servers")
        )
        posture.resource = str(protected_resource.get("resource", "") or "")
        posture.scopes = _string_list(protected_resource.get("scopes_supported"))
        if not posture.authorization_servers:
            posture.problems.append("no_authorization_server_advertised")
        if posture.resource and url:
            resource_host = (urlparse(posture.resource).hostname or "").lower()
            url_host = (urlparse(url).hostname or "").lower()
            if resource_host and url_host and resource_host != url_host:
                posture.problems.append("resource_host_mismatch")
    if authorization_server is not None:
        posture.code_challenge_methods = _string_list(
            authorization_server.get("code_challenge_methods_supported")
        )
        posture.grant_types = _string_list(authorization_server.get("grant_types_supported"))
        if not posture.scopes:
            posture.scopes = _string_list(authorization_server.get("scopes_supported"))
        if not posture.pkce_s256_offered:
            posture.problems.append("pkce_s256_not_offered")
        if posture.grant_types and "authorization_code" not in posture.grant_types:
            posture.problems.append("authorization_code_grant_not_offered")
    if posture.unauthenticated:
        posture.problems.append("unauthenticated_no_oauth_metadata")
    elif (
        not posture.protected_resource_supplied
        and not posture.authorization_server_supplied
        and posture.has_static_auth_header
    ):
        posture.problems.append("static_credential_only")
    return posture


def load_metadata_file(path: str | Path) -> dict:
    """Load an OAuth metadata mapping file. Raises ValueError on bad input.

    The file maps server names (as they appear in the client config)
    to the copies you saved::

        {
          "my-server": {
            "protected_resource": { ... RFC 9728 document ... },
            "authorization_server": { ... RFC 8414 document ... }
          }
        }

    Either document may be omitted per server. An omitted document is
    a finding about your evidence, not a reason to go fetch one.
    """
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: OAuth metadata must be a JSON object keyed by server name")
    for name, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: metadata for '{name}' must be a JSON object")
        for key in ("protected_resource", "authorization_server"):
            if key in entry and not isinstance(entry[key], dict):
                raise ValueError(f"{path}: '{key}' for '{name}' must be a JSON object")
    return data


def assess_config_servers(servers: list[dict], metadata: dict) -> list[OAuthPosture]:
    """Assess every remote entry in a normalized server list."""
    postures = []
    for server in servers:
        if server.get("transport") not in ("http", "sse"):
            continue
        entry = metadata.get(str(server.get("name", "")), {}) or {}
        postures.append(
            assess_posture(
                server,
                protected_resource=entry.get("protected_resource"),
                authorization_server=entry.get("authorization_server"),
            )
        )
    return postures


def format_postures(postures: list[OAuthPosture]) -> str:
    """Plain-text posture table, one block per server."""
    if not postures:
        return "no remote servers to assess."
    lines = []
    for posture in postures:
        lines.append(f"{posture.server}: {posture.verdict}")
        lines.append(f"  url: {posture.url or '(none)'}")
        advertised = ", ".join(posture.authorization_servers) or "none advertised"
        lines.append(f"  authorization server: {advertised}")
        methods = ", ".join(posture.code_challenge_methods) or "not supplied"
        lines.append(
            f"  PKCE methods: {methods} (S256: {'yes' if posture.pkce_s256_offered else 'no'})"
        )
        lines.append(f"  static auth header: {'yes' if posture.has_static_auth_header else 'no'}")
        if posture.problems:
            lines.append(f"  problems: {', '.join(posture.problems)}")
    return "\n".join(lines)
