"""Tests for the OAuth posture check and the oauth-posture command.

Everything here runs off saved metadata copies. No test reaches the
network, which is the point of the feature: the code under test has
no fetching path to exercise.
"""

import json

import pytest

from mcp_audit import assess_posture, audit_server, load_metadata_file
from mcp_audit.cli import main as cli_main
from mcp_audit.client_config import normalize_servers, scan_client_config
from mcp_audit.oauth_posture import assess_config_servers, format_postures

GOOD_PRM = {
    "resource": "https://mcp.example.com/mcp",
    "authorization_servers": ["https://auth.example.com"],
    "scopes_supported": ["tools:read"],
}
GOOD_ASM = {
    "issuer": "https://auth.example.com",
    "code_challenge_methods_supported": ["S256"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
}
REMOTE = {"name": "svc", "transport": "http", "url": "https://mcp.example.com/mcp", "headers": {}}


def test_good_posture_passes_clean():
    posture = assess_posture(REMOTE, GOOD_PRM, GOOD_ASM)
    assert posture.verdict == "oauth_with_pkce_s256"
    assert posture.authorization_server_advertised
    assert posture.pkce_s256_offered
    assert posture.problems == []


def test_no_metadata_and_no_header_is_unauthenticated():
    posture = assess_posture(REMOTE)
    assert posture.verdict == "unauthenticated"
    assert posture.unauthenticated
    assert "unauthenticated_no_oauth_metadata" in posture.problems


def test_plain_only_pkce_is_flagged():
    asm = {**GOOD_ASM, "code_challenge_methods_supported": ["plain"]}
    posture = assess_posture(REMOTE, GOOD_PRM, asm)
    assert posture.verdict == "oauth_without_pkce_s256"
    assert "pkce_s256_not_offered" in posture.problems


def test_missing_pkce_field_counts_as_not_offered():
    asm = {"issuer": "https://auth.example.com"}
    posture = assess_posture(REMOTE, GOOD_PRM, asm)
    assert not posture.pkce_s256_offered
    assert "pkce_s256_not_offered" in posture.problems


def test_prm_without_authorization_servers_is_flagged():
    posture = assess_posture(REMOTE, {"resource": "https://mcp.example.com/mcp"}, GOOD_ASM)
    assert "no_authorization_server_advertised" in posture.problems


def test_advertised_but_no_asm_is_unverified():
    posture = assess_posture(REMOTE, GOOD_PRM, None)
    assert posture.verdict == "oauth_advertised_unverified_pkce"


def test_static_header_only_is_static_credential():
    server = {**REMOTE, "headers": {"Authorization": "Bearer <redacted>"}}
    posture = assess_posture(server)
    assert posture.verdict == "static_credential_only"
    assert not posture.unauthenticated


def test_resource_host_mismatch_is_flagged():
    prm = {**GOOD_PRM, "resource": "https://other.example.net/mcp"}
    posture = assess_posture(REMOTE, prm, GOOD_ASM)
    assert "resource_host_mismatch" in posture.problems


def test_missing_authorization_code_grant_is_flagged():
    asm = {**GOOD_ASM, "grant_types_supported": ["client_credentials"]}
    posture = assess_posture(REMOTE, GOOD_PRM, asm)
    assert "authorization_code_grant_not_offered" in posture.problems


def _manifest(metadata_marker, metadata=None):
    manifest = {
        "server": {"name": "client-config"},
        "client_servers": normalize_servers(
            {"mcpServers": {"svc": {"url": "https://mcp.example.com/mcp"}}}, "test"
        ),
    }
    if metadata_marker:
        manifest["oauth_metadata"] = metadata or {}
    return manifest


def test_check_silent_without_oauth_metadata_key():
    report = audit_server(_manifest(False))
    assert report.findings_for("config_oauth_posture") == []


def test_check_fires_once_opted_in_with_empty_metadata():
    report = audit_server(_manifest(True))
    findings = report.findings_for("config_oauth_posture")
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_check_good_posture_has_no_findings():
    metadata = {"svc": {"protected_resource": GOOD_PRM, "authorization_server": GOOD_ASM}}
    report = audit_server(_manifest(True, metadata))
    assert report.findings_for("config_oauth_posture") == []


def test_check_loopback_unauthenticated_is_medium():
    manifest = {
        "server": {"name": "client-config"},
        "client_servers": normalize_servers(
            {"mcpServers": {"dev": {"url": "http://127.0.0.1:8080/mcp"}}}, "test"
        ),
        "oauth_metadata": {},
    }
    findings = audit_server(manifest).findings_for("config_oauth_posture")
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_stdio_entries_are_skipped():
    servers = normalize_servers(
        {
            "mcpServers": {
                "local": {"command": "/bin/server"},
                "svc": {"url": "https://x.example/mcp"},
            }
        },
        "test",
    )
    postures = assess_config_servers(servers, {})
    assert [p.server for p in postures] == ["svc"]
    assert "svc: unauthenticated" in format_postures(postures)


def test_load_metadata_file_rejects_bad_shapes(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"svc": {"protected_resource": "not-an-object"}}))
    with pytest.raises(ValueError):
        load_metadata_file(bad)
    bad.write_text(json.dumps(["not", "an", "object"]))
    with pytest.raises(ValueError):
        load_metadata_file(bad)


def _write_demo_files(tmp_path):
    config = {
        "mcpServers": {
            "good-remote": {"url": "https://mcp.example.com/mcp"},
            "open-remote": {"url": "https://open.example.com/mcp"},
        }
    }
    metadata = {
        "good-remote": {"protected_resource": GOOD_PRM, "authorization_server": GOOD_ASM},
        "open-remote": {},
    }
    config_path = tmp_path / "config.json"
    metadata_path = tmp_path / "metadata.json"
    config_path.write_text(json.dumps(config))
    metadata_path.write_text(json.dumps(metadata))
    return config_path, metadata_path


def test_scan_client_config_with_oauth_metadata(tmp_path):
    config_path, metadata_path = _write_demo_files(tmp_path)
    metadata = load_metadata_file(metadata_path)
    report = scan_client_config(config_path, oauth_metadata=metadata)
    findings = report.findings_for("config_oauth_posture")
    assert [f.target for f in findings] == ["server:open-remote"]


def test_oauth_posture_cli_table_and_exit_code(tmp_path, capsys):
    config_path, metadata_path = _write_demo_files(tmp_path)
    rc = cli_main(["oauth-posture", "--config", str(config_path), "--metadata", str(metadata_path)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "good-remote: oauth_with_pkce_s256" in out
    assert "open-remote: unauthenticated" in out


def test_oauth_posture_cli_json(tmp_path, capsys):
    config_path, metadata_path = _write_demo_files(tmp_path)
    rc = cli_main(
        [
            "oauth-posture",
            "--config",
            str(config_path),
            "--metadata",
            str(metadata_path),
            "--format",
            "json",
        ]
    )
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert {row["server"]: row["verdict"] for row in data} == {
        "good-remote": "oauth_with_pkce_s256",
        "open-remote": "unauthenticated",
    }


def test_oauth_posture_cli_missing_file_is_exit_2(tmp_path, capsys):
    rc = cli_main(
        [
            "oauth-posture",
            "--config",
            str(tmp_path / "nope.json"),
            "--metadata",
            str(tmp_path / "no.json"),
        ]
    )
    assert rc == 2


def test_scan_config_cli_with_oauth_metadata(tmp_path, capsys):
    config_path, metadata_path = _write_demo_files(tmp_path)
    rc = cli_main(
        [
            "scan-config",
            "--path",
            str(config_path),
            "--oauth-metadata",
            str(metadata_path),
            "--fail-on",
            "never",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "config_oauth_posture" in out
