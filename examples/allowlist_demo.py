"""Run the phantom and shadow checks against the bundled fixtures.

    python examples/allowlist_demo.py

Scans examples/client-configs/shadow_mcp.json against
examples/client-configs/team_allowlist.json and prints only the
config_phantom_server and config_shadow_localhost findings, so you
can see the two new checks on their own. Expected: phantom findings
for mystery-remote (not on the list), swapped-remote (allowlisted
name, different URL), and shadow-dev (not on the list), plus one
shadow finding for shadow-dev, a localhost server with no auth.
"""

from __future__ import annotations

from pathlib import Path

from mcp_audit.allowlist import load_allowlist
from mcp_audit.client_config import scan_client_config

HERE = Path(__file__).resolve().parent
CONFIGS = HERE / "client-configs"
WANTED = {"config_phantom_server", "config_shadow_localhost"}


def main() -> int:
    allowlist = load_allowlist(CONFIGS / "team_allowlist.json")
    report = scan_client_config(
        CONFIGS / "shadow_mcp.json", source_label="demo", allowlist=allowlist
    )
    shown = [f for f in report.findings if f.check_id in WANTED]
    for finding in shown:
        print(f"[{finding.severity.upper()}] {finding.target} ({finding.check_id})")
        print(f"  {finding.title}")
    print(f"\n{len(shown)} phantom/shadow finding(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
