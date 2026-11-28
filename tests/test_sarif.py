"""SARIF export tests: the format GitHub code scanning actually reads."""

import json

from mcp_audit import audit_server, default_checks
from mcp_audit.report import _sarif_fingerprint, format_report


def _vuln_manifest():
    return {
        "server": {"name": "bad-server"},
        "tools": [
            {
                "name": "run_shell",
                "description": "Run a shell command.",
                "inputSchema": {"properties": {"command": {"type": "string"}}},
            }
        ],
    }


def _sarif(manifest=None):
    report = audit_server(manifest or _vuln_manifest())
    return json.loads(format_report(report, "sarif")), report


def test_sarif_top_level_shape():
    sarif, _ = _sarif()
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "mcp-audit"
    assert driver["semanticVersion"] == driver["version"]
    assert driver["informationUri"].startswith("https://github.com/")
    assert run["invocations"] == [{"executionSuccessful": True}]


def test_sarif_rules_carry_help_and_scores():
    sarif, _ = _sarif()
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == len(default_checks())
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert "Why " in rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        props = rule["properties"]
        assert "security" in props["tags"]
        assert 0.0 <= float(props["security-severity"]) <= 10.0


def test_sarif_results_resolve_to_rules():
    sarif, report = _sarif()
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    results = sarif["runs"][0]["results"]
    assert len(results) == len(report.findings)
    for result in results:
        rule = rules[result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]


def test_sarif_result_carries_fix_and_target():
    sarif, _ = _sarif()
    result = sarif["runs"][0]["results"][0]
    assert "Fix: " in result["message"]["text"]
    assert result["properties"]["remediation"]
    assert result["properties"]["severity_rationale"]
    location = result["locations"][0]
    assert location["logicalLocations"][0]["name"] == result["properties"]["target"]
    # Targets are manifest elements, not files: the artifact is the manifest.
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "bad-server"


def test_sarif_level_mapping():
    sarif, report = _sarif()
    by_severity = {}
    for finding, result in zip(report.findings, sarif["runs"][0]["results"], strict=True):
        by_severity.setdefault(finding.severity, result["level"])
    for severity, level in by_severity.items():
        expected = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
        assert level == expected[severity]


def test_sarif_fingerprints_are_stable_and_distinct():
    first, _ = _sarif()
    second, _ = _sarif()
    fp_first = [r["partialFingerprints"]["mcpAuditFinding/v1"] for r in first["runs"][0]["results"]]
    fp_second = [
        r["partialFingerprints"]["mcpAuditFinding/v1"] for r in second["runs"][0]["results"]
    ]
    assert fp_first == fp_second
    assert len(set(fp_first)) == len(fp_first)
    assert _sarif_fingerprint("a", "tool:x", "T") != _sarif_fingerprint("a", "tool:y", "T")


def test_sarif_clean_report_has_rules_and_no_results():
    clean = {
        "server": {"name": "good-server"},
        "tools": [
            {
                "name": "server_time",
                "description": "Return the server time.",
                "annotations": {"readOnlyHint": True, "rate_limit": "60/min"},
            }
        ],
    }
    sarif, report = _sarif(clean)
    assert report.findings == []
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"]
    assert sarif["runs"][0]["properties"]["summary"]["critical"] == 0


def test_sarif_run_properties_summarize_counts():
    sarif, report = _sarif()
    summary = sarif["runs"][0]["properties"]["summary"]
    assert summary == report.counts()
    artifacts = sarif["runs"][0]["artifacts"]
    assert artifacts == [{"location": {"uri": "bad-server"}}]


def test_sarif_sample_file_matches_current_shape():
    import pathlib

    sample = pathlib.Path(__file__).parent.parent / "examples" / "sample.sarif"
    data = json.loads(sample.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "mcp-audit"
    assert run["results"], "the sample should show real findings, not an empty run"
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert "mcpAuditFinding/v1" in result["partialFingerprints"]
