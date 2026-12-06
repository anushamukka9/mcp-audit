"""Tests for the team allowlist, phantom-server, and shadow-localhost checks."""

import json
from pathlib import Path

import pytest

from mcp_audit import audit_server
from mcp_audit.allowlist import TeamAllowlist, load_allowlist
from mcp_audit.cli import main as cli_main
from mcp_audit.client_config import normalize_servers, scan_client_config

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "client-configs"

CONFIG = {
    "mcpServers": {
        "approved-local": {"command": "/usr/local/bin/server"},
        "approved-remote": {
            "url": "https://mcp.example.com/mcp",
            "headers": {"Authorization": "Bearer abc"},
        },
        "mystery-remote": {
            "url": "https://mystery.example.com/mcp",
            "headers": {"Authorization": "Bearer abc"},
        },
        "shadow-dev": {"url": "http://127.0.0.1:8080/mcp"},
        "local-authed": {
            "url": "http://localhost:9000/mcp",
            "headers": {"Authorization": "Bearer abc"},
        },
        "swapped-remote": {
            "url": "https://mcp.example.net/mcp",
            "headers": {"Authorization": "Bearer abc"},
        },
    }
}

ALLOWLIST = TeamAllowlist.from_dict(
    {
        "allowed_servers": [
            {"name": "approved-local", "command": "/usr/local/bin/server"},
            {"name": "approved-remote", "url": "https://mcp.example.com/mcp"},
            {"name": "swapped-remote", "url": "https://mcp.example.com/mcp"},
            "local-authed",
        ]
    }
)


def _scan(config, allowlist=None):
    manifest = {
        "server": {"name": "client-config"},
        "client_servers": normalize_servers(config, "test"),
    }
    if allowlist is not None:
        manifest["team_allowlist"] = allowlist.to_dict()
    return audit_server(manifest)


def _by_target(report, check_id):
    return {f.target: f for f in report.findings if f.check_id == check_id}


def test_allowlist_parses_names_and_pins():
    assert "approved-local" in ALLOWLIST
    pinned = {"name": "approved-local", "command": "/usr/local/bin/server"}
    assert ALLOWLIST.mismatch(pinned) is None
    assert ALLOWLIST.mismatch({"name": "approved-local", "command": "/tmp/other"}) is not None
    assert ALLOWLIST.names() == sorted(ALLOWLIST.names())


def test_allowlist_rejects_duplicates_and_bad_shapes():
    with pytest.raises(ValueError):
        TeamAllowlist.from_dict({"allowed_servers": ["a", "a"]})
    with pytest.raises(ValueError):
        TeamAllowlist.from_dict({"nope": []})
    with pytest.raises(ValueError):
        TeamAllowlist.from_dict({"allowed_servers": [42]})


def test_allowlist_accepts_plain_list():
    allowlist = TeamAllowlist.from_dict(["one", {"name": "two", "url": "https://x.example/mcp"}])
    assert allowlist.names() == ["one", "two"]


def test_phantom_fires_for_unlisted_server():
    findings = _by_target(_scan(CONFIG, ALLOWLIST), "config_phantom_server")
    assert findings["server:mystery-remote"].severity == "high"
    assert "not on the team allowlist" in findings["server:mystery-remote"].title


def test_phantom_silent_for_approved_entries():
    findings = _by_target(_scan(CONFIG, ALLOWLIST), "config_phantom_server")
    assert "server:approved-local" not in findings
    assert "server:approved-remote" not in findings
    assert "server:local-authed" not in findings


def test_phantom_fires_on_pin_mismatch():
    findings = _by_target(_scan(CONFIG, ALLOWLIST), "config_phantom_server")
    assert "server:swapped-remote" in findings
    assert "points somewhere else" in findings["server:swapped-remote"].title
    assert "mcp.example.com" in findings["server:swapped-remote"].explanation


def test_phantom_silent_without_allowlist():
    report = _scan(CONFIG)
    assert _by_target(report, "config_phantom_server") == {}


def test_shadow_fires_for_localhost_without_auth():
    findings = _by_target(_scan(CONFIG), "config_shadow_localhost")
    assert list(findings) == ["server:shadow-dev"]
    assert findings["server:shadow-dev"].severity == "high"


def test_shadow_silent_for_authed_localhost_and_remote():
    findings = _by_target(_scan(CONFIG), "config_shadow_localhost")
    assert "server:local-authed" not in findings
    assert "server:mystery-remote" not in findings


def test_shadow_covers_ipv6_and_localhost_names():
    config = {
        "mcpServers": {
            "v6": {"url": "http://[::1]:8080/mcp"},
            "named": {"url": "http://localhost:8080/mcp"},
        }
    }
    findings = _by_target(_scan(config), "config_shadow_localhost")
    assert set(findings) == {"server:v6", "server:named"}


def test_scan_client_config_with_allowlist_file(tmp_path):
    allowlist_path = tmp_path / "allowlist.json"
    allowlist_path.write_text(json.dumps(ALLOWLIST.to_dict()))
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(CONFIG))
    report = scan_client_config(config_path, allowlist=load_allowlist(allowlist_path))
    targets = _by_target(report, "config_phantom_server")
    assert "server:mystery-remote" in targets
    for finding in report.findings:
        assert finding.severity_rationale, finding.check_id


def test_cli_scan_config_with_allowlist(tmp_path, capsys):
    allowlist_path = tmp_path / "allowlist.json"
    allowlist_path.write_text(json.dumps(ALLOWLIST.to_dict()))
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(CONFIG))
    code = cli_main(["scan-config", "--path", str(config_path), "--allowlist", str(allowlist_path)])
    assert code == 1
    out = capsys.readouterr().out
    assert "mystery-remote" in out
    assert "config_phantom_server" in out


def test_cli_scan_config_bad_allowlist(tmp_path, capsys):
    bad = tmp_path / "allowlist.json"
    bad.write_text("{not json")
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps(CONFIG))
    code = cli_main(["scan-config", "--path", str(config_path), "--allowlist", str(bad)])
    assert code == 2
    assert "allowlist" in capsys.readouterr().err


def test_bundled_fixtures():
    allowlist = load_allowlist(EXAMPLES / "team_allowlist.json")
    report = scan_client_config(
        EXAMPLES / "shadow_mcp.json", source_label="fixture", allowlist=allowlist
    )
    phantom = _by_target(report, "config_phantom_server")
    assert set(phantom) == {
        "server:mystery-remote",
        "server:shadow-dev",
        "server:swapped-remote",
    }
    shadow = _by_target(report, "config_shadow_localhost")
    assert list(shadow) == ["server:shadow-dev"]


def test_new_checks_silent_on_server_manifests():
    report = audit_server(
        {
            "server": {"name": "s"},
            "tools": [
                {
                    "name": "read_file",
                    "description": "Read a file.",
                    "inputSchema": {"properties": {"path": {"type": "string"}}},
                }
            ],
        }
    )
    ids = {f.check_id for f in report.findings}
    assert "config_phantom_server" not in ids
    assert "config_shadow_localhost" not in ids
