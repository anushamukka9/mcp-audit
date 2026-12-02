"""Tests for the GitHub Actions code-scanning example.

The example workflow is documentation that runs in other people's CI,
so its load-bearing pieces are pinned here: the permission the upload
needs, the continue-on-error / always() / gate trio that keeps alerts
uploading on a failing scan without swallowing the failure, and a
scan command whose flags the real CLI accepts.
"""

import json
from pathlib import Path

from mcp_audit.cli import main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "github-actions" / "mcp-audit.yml"
WALKTHROUGH = EXAMPLE.parent / "README.md"


def _workflow() -> str:
    return EXAMPLE.read_text(encoding="utf-8")


def test_workflow_grants_code_scanning_write():
    text = _workflow()
    assert "security-events: write" in text
    assert "contents: read" in text


def test_workflow_uploads_sarif_with_a_category():
    text = _workflow()
    assert "github/codeql-action/upload-sarif@v4" in text
    assert "sarif_file: mcp-audit.sarif" in text
    assert "category: mcp-audit" in text


def test_workflow_keeps_the_upload_and_gate_trio():
    # Scan can fail without stopping the job, the upload still runs,
    # and the gate step turns the job red again. All three or the
    # example silently stops reporting or stops failing.
    text = _workflow()
    assert "continue-on-error: true" in text
    assert "if: always()" in text
    assert "if: steps.audit.outcome == 'failure'" in text


def test_workflow_scan_command_uses_real_flags(tmp_path, capsys):
    # The exact flags the workflow documents, run against the bundled
    # vulnerable manifest: SARIF out, exit 1 on the high threshold.
    manifest = EXAMPLE.parent.parent / "vulnerable_manifest.json"
    assert main(["scan", str(manifest), "--format", "sarif", "--fail-on", "high"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]


def test_workflow_version_pin_matches_the_package():
    from mcp_audit import __version__

    assert f"mcp-audit=={__version__}" in _workflow()


def test_walkthrough_covers_the_upload_failures():
    text = WALKTHROUGH.read_text(encoding="utf-8")
    for topic in ["security-events: write", "continue-on-error", "category", "fork"]:
        assert topic in text, topic
