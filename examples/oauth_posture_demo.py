"""OAuth posture demo: grade three remote servers from saved metadata.

Run it:

    python examples/oauth_posture_demo.py

It reads examples/oauth-posture/config.json (three remote entries and
one stdio entry) and examples/oauth-posture/metadata.json (saved
copies of the discovery documents for two of them), then prints the
posture for each remote server and the findings the
config_oauth_posture check raises. Nothing is fetched: the
open-remote server has no metadata copy on file, and that absence is
reported as its posture instead of being filled in by a probe.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mcp_audit.client_config import load_config_file, normalize_servers, scan_client_config
from mcp_audit.oauth_posture import assess_config_servers, format_postures, load_metadata_file

HERE = Path(__file__).resolve().parent / "oauth-posture"


def main() -> int:
    metadata = load_metadata_file(HERE / "metadata.json")
    config = load_config_file(HERE / "config.json")
    servers = normalize_servers(config, "oauth-posture-demo")
    postures = assess_config_servers(servers, metadata)
    print(format_postures(postures))
    print()
    report = scan_client_config(HERE / "config.json", oauth_metadata=metadata)
    findings = report.findings_for("config_oauth_posture")
    print(f"config_oauth_posture findings: {len(findings)}")
    for finding in findings:
        print(f"  [{finding.severity.upper()}] {finding.target}: {finding.title}")
    good = next(p for p in postures if p.server == "good-remote")
    weak = next(p for p in postures if p.server == "weak-remote")
    open_remote = next(p for p in postures if p.server == "open-remote")
    assert good.verdict == "oauth_with_pkce_s256" and not good.problems
    assert weak.verdict == "oauth_without_pkce_s256"
    assert open_remote.verdict == "unauthenticated"
    assert len(postures) == 3, "the stdio entry is not a remote server and is skipped"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
