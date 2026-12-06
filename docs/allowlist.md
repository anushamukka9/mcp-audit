# Team allowlists, phantom servers, and shadow localhost servers

Two questions a config scan could not answer before this release:
is every server in this config one we approved, and is any of them a
localhost server that anything on this machine can call? The first
is the phantom server problem, the second is the shadow server
problem. Both showed up in the writing about MCP through late 2026:
installers and tool updates adding servers to configs silently, and
dev servers left listening on loopback with no auth and no owner.

## The allowlist file

A small JSON file your team keeps, ideally in the repo next to the
project config it describes:

```json
{
    "allowed_servers": [
        "filesystem",
        {"name": "team-remote", "url": "https://mcp.example.com/mcp"},
        {"name": "local-db", "command": "uvx"}
    ]
}
```

- A plain string approves that server name with any details.
- An object approves the name and pins one detail: `url` for a
  remote entry, `command` for a stdio entry. If the config entry
  with that name points somewhere else, it is flagged as a mismatch.
  A known name at a new endpoint is how a trusted entry gets swapped
  without the name ever changing, so the pin is the part that earns
  its keep.
- Names match exactly, case included. There are no wildcards, on
  purpose: a wildcard approves the server you have not seen yet.

## Running it

```bash
mcp-audit scan-config --path .mcp.json --allowlist team_allowlist.json
```

Without `--allowlist`, the phantom check stays silent. There is no
approved set to diff against, and flagging every server would just
train people to ignore the report.

From Python:

```python
from mcp_audit.allowlist import load_allowlist
from mcp_audit.client_config import scan_client_config

allowlist = load_allowlist("team_allowlist.json")
report = scan_client_config(".mcp.json", allowlist=allowlist)
```

## What fires

| Check | Severity | What it catches |
|---|---|---|
| `config_phantom_server` | high | A config entry whose name is not on the allowlist, or whose URL or command does not match the pin the allowlist carries for that name |
| `config_shadow_localhost` | high | An HTTP/SSE entry pointing at localhost, 127.0.0.1, or ::1 with no Authorization or API-key header |

The shadow check overlaps `config_unauthenticated_http` on purpose.
That check rates a no-auth localhost entry medium, as a hygiene
nudge. The shadow check rates the same entry high, as a reachability
finding: any process running as you can call a loopback server, and
web pages can reach loopback addresses too. If your team only wants
one of the two views, disable the other in a policy file (see
[configuration.md](configuration.md)).

## Honest limits

- Reachability is read from the config, not probed. "Reachable on
  localhost" means the config points the client at a loopback URL
  and sets no auth header. Nothing here connects to the server. If
  you want to know what a running server actually answers, that is
  `mcp-audit live` (see [live-audit.md](live-audit.md)).
- The allowlist is only as current as the last person who edited
  it. A phantom finding often means the list is stale, not that the
  server is hostile. The finding is the prompt to decide which, and
  to write the decision down in the list.
- A pinned URL catches an endpoint swap. It does not catch a server
  that changed its tools behind the same URL. That is a different
  check, in a different tool (tool-description drift lives in
  output-contracts).

## Fixtures

`examples/client-configs/shadow_mcp.json` is a config with two
approved entries, one unlisted remote, one allowlisted name pointing
at a swapped URL, and one no-auth localhost server.
`examples/client-configs/team_allowlist.json` is the matching list.
`examples/allowlist_demo.py` runs just the two new checks against
them:

```bash
python examples/allowlist_demo.py
mcp-audit scan-config --path examples/client-configs/shadow_mcp.json --allowlist examples/client-configs/team_allowlist.json
```
