# OAuth posture check

Remote MCP servers are supposed to protect themselves with OAuth
2.1: the server publishes Protected Resource Metadata (RFC 9728)
naming an authorization server, and that authorization server
publishes its own metadata (RFC 8414) offering PKCE with S256. In
practice only a small share of public servers do this at all. This
check grades the posture of the remote servers in your client config
from the discovery documents, so you can see which case each server
is in before you connect a client to it.

## How to run it

Save copies of the two discovery documents for each remote server
into one metadata file, keyed by the server name in your config:

```json
{
  "my-server": {
    "protected_resource": { "...": "the RFC 9728 document" },
    "authorization_server": { "...": "the RFC 8414 document" }
  }
}
```

Either document may be omitted for a server. Then either grade the
posture on its own:

```bash
mcp-audit oauth-posture --config ~/.cursor/mcp.json --metadata oauth-metadata.json
```

which prints one block per remote server (verdict, authorization
server advertised, PKCE methods, static header, problems) and exits
1 when any server reads as unauthenticated, OAuth without PKCE
S256, or no OAuth signal; or fold the findings into a config scan:

```bash
mcp-audit scan-config --oauth-metadata oauth-metadata.json
```

From Python: `mcp_audit.oauth_posture.assess_posture`,
`assess_config_servers`, and `load_metadata_file`, or pass
`oauth_metadata=` to `scan_client_config`. Worked files live in
`examples/oauth-posture/`, and `examples/oauth_posture_demo.py`
runs them end to end: one server with OAuth and S256, one whose
authorization server offers plain PKCE only, and one with no
metadata on file at all.

## What is checked

For each remote (HTTP or SSE) entry in the config, against the
documents you supplied:

- **Authorization server advertised.** The Protected Resource
  Metadata lists at least one entry in `authorization_servers`.
  An empty or missing list means a client has nowhere to run a flow.
- **PKCE S256 offered.** The Authorization Server Metadata lists
  `S256` in `code_challenge_methods_supported`. Plain-only, or the
  field missing entirely, counts as not offered: OAuth 2.1 and the
  MCP authorization spec require S256.
- **authorization_code grant offered.** When
  `grant_types_supported` is present, it has to include
  `authorization_code`, or an MCP client has no interactive flow.
- **Resource host matches.** The host of the Protected Resource
  Metadata `resource` value matches the host of the config URL.
- **Unauthenticated.** The entry carries no Authorization header
  and no metadata copy was supplied for it. On the evidence on
  file, that server reads as unauthenticated.
- **Static credential only.** The entry carries an Authorization
  header but no metadata copy was supplied. That is reported at
  low severity as a note, not a failure: a static credential is
  not OAuth, and the report says so instead of dressing it up.

Verdicts: `oauth_with_pkce_s256`, `oauth_without_pkce_s256`,
`oauth_advertised_unverified_pkce` (an authorization server is
advertised but you supplied no copy of its metadata, so PKCE
cannot be checked), `static_credential_only`, `unauthenticated`,
and `no_oauth_signal`.

## What is not checked

This is the part to read before trusting the output:

- **Nothing is fetched.** The check never requests a discovery
  document, never probes a server, and makes no network calls of
  any kind. It grades copies you supply. If you have no copy, it
  says so; it does not go and get one. Servers you do not own are
  never probed by this tool.
- **Metadata is taken at face value.** A document that claims S256
  is graded as offering S256. Whether the authorization server
  actually enforces PKCE, rejects plain challenges, or validates
  tokens correctly can only be learned by running a flow against
  it, which this check does not do.
- **No token validation.** Issued tokens, expiry, audience, and
  scope enforcement at call time are all outside the evidence a
  discovery document carries.
- **Freshness is yours.** A saved copy can go stale. The posture
  you get is the posture of the copies on file, dated whenever you
  saved them, not a live reading.
- **stdio servers are out of scope.** They run locally under your
  own account; OAuth posture does not apply to them, and they are
  skipped.
