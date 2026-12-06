"""Team allowlists for MCP client configs.

A team allowlist is the list of MCP servers a team has actually
approved: the names that are supposed to appear in a client config,
and optionally the URL or command each name is supposed to point at.
Anything in a config that is not on the list is a phantom server: it
may be a leftover experiment, a copy-paste from a tutorial, or the
silent edit from the November 2026 Postman incident, where a desktop
update rewrote agent configs and registered a remote MCP endpoint
nobody had reviewed.

File format (JSON)::

    {
        "allowed_servers": [
            "filesystem",
            {"name": "team-remote", "url": "https://mcp.example.com/mcp"},
            {"name": "local-db", "command": "uvx"}
        ]
    }

A plain entry approves the name with any transport details. An object
entry also pins the URL (remote entries) or the command (stdio
entries): if the config entry with that name points somewhere else,
the phantom check flags it as an allowlist mismatch, because a known
name pointing at a new endpoint is exactly how a trusted entry gets
swapped.

Matching is exact and case-sensitive. No wildcards, on purpose: a
wildcard allowlist approves the thing you have not seen yet, which is
the problem this file exists to catch.

This module only reads a local file. Nothing is probed or fetched.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AllowlistEntry:
    """One approved server: a name, plus an optional pinned url/command."""

    name: str
    url: str | None = None
    command: str | None = None

    def to_dict(self) -> dict:
        out: dict = {"name": self.name}
        if self.url:
            out["url"] = self.url
        if self.command:
            out["command"] = self.command
        return out


@dataclass
class TeamAllowlist:
    """The parsed allowlist: lookup by name, mismatch checks."""

    entries: dict[str, AllowlistEntry] = field(default_factory=dict)

    def __contains__(self, name: str) -> bool:
        return name in self.entries

    def __len__(self) -> int:
        return len(self.entries)

    def names(self) -> list[str]:
        return sorted(self.entries)

    def mismatch(self, server: dict) -> str | None:
        """Why this config entry fails its allowlist pin, or None.

        Returns None when the name is not on the list at all (that is
        the plain phantom case, reported by the caller) and when the
        entry matches every pin it carries.
        """
        entry = self.entries.get(str(server.get("name", "")))
        if entry is None:
            return None
        if entry.url and str(server.get("url", "") or "") != entry.url:
            return (
                f"allowlist pins '{entry.name}' to {entry.url} but the "
                f"config points at {server.get('url', '') or '(no url)'}"
            )
        if entry.command and str(server.get("command", "") or "") != entry.command:
            return (
                f"allowlist pins '{entry.name}' to command "
                f"'{entry.command}' but the config runs "
                f"'{server.get('command', '') or '(no command)'}'"
            )
        return None

    def to_dict(self) -> dict:
        return {"allowed_servers": [self.entries[n].to_dict() for n in self.names()]}

    @classmethod
    def from_dict(cls, data: object) -> TeamAllowlist:
        if isinstance(data, list):
            raw = data
        elif isinstance(data, dict):
            raw = data.get("allowed_servers", data.get("servers"))
            if raw is None:
                raise ValueError("allowlist must carry an 'allowed_servers' list")
        else:
            raise ValueError("allowlist must be a JSON object or list")
        if not isinstance(raw, list):
            raise ValueError("'allowed_servers' must be a list")
        entries: dict[str, AllowlistEntry] = {}
        for item in raw:
            if isinstance(item, str):
                entry = AllowlistEntry(name=item)
            elif isinstance(item, dict) and item.get("name"):
                entry = AllowlistEntry(
                    name=str(item["name"]),
                    url=str(item["url"]) if item.get("url") else None,
                    command=str(item["command"]) if item.get("command") else None,
                )
            else:
                raise ValueError(f"allowlist entry must be a name or an object: {item!r}")
            if entry.name in entries:
                raise ValueError(f"allowlist names '{entry.name}' twice")
            entries[entry.name] = entry
        return cls(entries=entries)


def load_allowlist(path: str | Path) -> TeamAllowlist:
    """Read and parse one allowlist file. Raises ValueError on bad input."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return TeamAllowlist.from_dict(data)


__all__ = ["AllowlistEntry", "TeamAllowlist", "load_allowlist"]
