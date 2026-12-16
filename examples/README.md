# Examples

Runnable programs and sample manifests. Everything here runs against the
repo checkout (install the package first: `pip install -e .`).

## Manifests

- `vulnerable_manifest.json`: a hand-written manifest that trips the
  scanner on purpose (20 findings: 3 critical, 6 high, 6 medium, 5 low).
  Scan it with `mcp-audit scan examples/vulnerable_manifest.json`.
- `clean_manifest.json`: zero findings, and a reasonable template for how
  to write a manifest.

## audit_fixture_server.py

End-to-end walkthrough: extracts a manifest from the deliberately
vulnerable server source in `fixtures/vulnerable_server/server.py` with
the static extractor, audits it, and prints the report.

```bash
python examples/audit_fixture_server.py
python examples/audit_fixture_server.py --format markdown
python examples/audit_fixture_server.py --format html > report.html
```

The fixture trips all 18 static checks (42 findings: 2 critical, 17 high,
15 medium, 8 low), so this doubles as the nastiest test asset in the
repo. Open the fixture source alongside the output to see each issue in
the code that caused it.

`live_audit_demo.py` is the live-mode counterpart: it starts a
deliberately exposed MCP server in a thread (no auth, shell tool, bound
localhost for safety with a declared 0.0.0.0 deployment) and runs the
real probe against it, so you can watch `unauthenticated_exposure`,
`exposed_bind`, and `network_tool_bridge` fire without deploying
anything.

```bash
python examples/live_audit_demo.py
python examples/live_audit_demo.py --format markdown
```

## github-actions/

A complete GitHub Actions workflow that audits a manifest on every
pull request and uploads the findings to code scanning, plus a
walkthrough of the setup and the three mistakes that stop the alerts
from appearing (the missing `security-events` permission, the upload
skipped because the scan step failed, and two scans sharing one
category).

```bash
cp examples/github-actions/mcp-audit.yml .github/workflows/mcp-audit.yml
# then change the manifest path in the scan step
```

## client-configs/

Sample client configs for `scan-config`, one per client shape:

- `client-configs/windsurf_mcp_config.json`: a Windsurf config using
  the `serverUrl` spelling. Trips four checks (unpinned package,
  plaintext secret, unauthenticated HTTP, plaintext HTTP).
- `client-configs/cursor_project_mcp.json`: a clean project-level
  Cursor config (`.cursor/mcp.json`). Zero findings.
- `client-configs/shadow_mcp.json` with
  `client-configs/team_allowlist.json`: a matched pair for the
  phantom and shadow checks (one unlisted remote, one swapped
  endpoint, one no-auth localhost server). `allowlist_demo.py`
  runs just those two checks against them.

## oauth-posture/

A config and a metadata file holding saved OAuth discovery
documents for three remote servers: one with OAuth and PKCE S256,
one whose authorization server offers plain PKCE only, and one
with no metadata on file. `oauth_posture_demo.py` grades all
three and runs the `config_oauth_posture` check over them.
Nothing is fetched.

```bash
python examples/oauth_posture_demo.py
mcp-audit oauth-posture --config examples/oauth-posture/config.json --metadata examples/oauth-posture/metadata.json
```

```bash
mcp-audit scan-config --path examples/client-configs/windsurf_mcp_config.json
mcp-audit scan-config --path examples/client-configs/shadow_mcp.json --allowlist examples/client-configs/team_allowlist.json
python examples/allowlist_demo.py
```
