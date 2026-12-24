# mcp-audit

Security auditing for MCP servers. Point it at your server's tool,
resource, and prompt manifest and it flags the issues it can see
statically: injected instructions in descriptions, over-broad tools,
dangerous tool pairs, exposed secrets, and more. Or point it at a
*running* server with live mode and it enumerates the real tool surface
over the protocol, including a genuine unauthenticated-access probe.
Deterministic, no model calls. The static scan never touches the
network; live mode is the explicit, opt-in exception.

## Why this exists

MCP servers hand the model tools, and every tool is attack surface. A tool
description is model-visible text, which makes it a quiet channel for
prompt injection. A file reader plus a webhook sender is an exfiltration
kit wearing a trench coat. Nobody was checking for any of this in a
systematic way, so I wrote the checker I wanted to run against my own
servers.

The contract is strict on purpose: everything is pattern matching over the
manifest. That means it answers in milliseconds, it never phones home with
your server definition, and its behavior is fully readable in the source.
It also means it cannot see what the manifest does not say. Read the
honest limitations before you trust it with anything important.

## Quickstart

```bash
pip install mcp-audit
```

```bash
$ mcp-audit scan manifest.json

mcp-audit: acme-ops-server - 20 finding(s)
severity: critical=3, high=6, medium=6, low=5

[CRITICAL] tool:run_shell
           Tool 'run_shell' allows arbitrary shell execution (broad_tool)
[CRITICAL] resource:app-env
           Resource 'app-env' points at credentials or keys (sensitive_resource)
[HIGH    ] server:app-env + post_webhook
           Exfiltration path: resource 'app-env' holds sensitive data, tool 'post_webhook' reaches the network (exfiltration_path)
...
```

Or from Python:

```python
from mcp_audit import AuditPolicy, audit_server

report = audit_server(manifest)
for finding in report.findings:
    print(finding.severity, finding.target, finding.title)
    print("  why:", finding.explanation)
    print("  fix:", finding.remediation)

policy = AuditPolicy(fail_on="high", allowlist={"no_rate_limit": ["tool:search_docs"]})
report = audit_server(manifest, policy=policy)
print("passed:", policy.passes(report))
```

Machine-readable output for CI:

```bash
mcp-audit scan manifest.json --format json      # JSON report
mcp-audit scan manifest.json --format sarif     # GitHub code scanning
mcp-audit scan manifest.json --format markdown  # paste into a PR
mcp-audit scan manifest.json --format html      # standalone page to share
```

From Python, every format is one call away:

```python
from mcp_audit.report import format_report

html = format_report(report, "html")
```

Try it on the bundled examples: `examples/vulnerable_manifest.json` (20
findings on purpose) and `examples/clean_manifest.json` (zero findings,
and a decent template for how to write a manifest). For the full
walkthrough, `examples/audit_fixture_server.py` extracts a manifest from
the deliberately vulnerable server in `fixtures/vulnerable_server/` and
audits it: all 18 static checks fire, 42 findings, which makes the fixture the
nastiest test asset in the repo. Open the fixture source next to the
output to see each issue in the code that caused it.

## Live-server audit

Static manifests describe what a server *should* expose. Live mode asks
the server itself:

```bash
$ mcp-audit live --url http://127.0.0.1:8080/mcp --bind 0.0.0.0

mcp-audit: acme-ops-server - 9 finding(s)
severity: critical=1, high=3, medium=3, low=2

[CRITICAL] server:acme-ops-server
           MCP transport is exposed without authentication (unauthenticated_exposure)
[HIGH    ] server:acme-ops-server
           Transport bound to 0.0.0.0 on port 8080 (exposed_bind)
...
```

It connects over streamable HTTP or legacy SSE (or launches the server
over stdio with `--command "python server.py"`), runs the MCP handshake,
and enumerates tools, resources, and prompts. The auth probe is real: an
unauthenticated `tools/list` goes out first, and if the server answers,
that is the Ruflo failure mode (CVE-2026-59726) measured, not guessed.
If the server answers 401/403, pass `--header "Authorization: Bearer
$TOKEN"` to enumerate behind auth.

`examples/live_audit_demo.py` runs the whole thing against a
deliberately exposed local server so you can watch the live checks fire
without deploying anything. See [docs/live-audit.md](docs/live-audit.md).

## Scanning client configs

Your MCP client config is attack surface too. `scan-config` reads your
Claude Desktop, Cursor, Windsurf, or Claude Code config (global and
project files alike) and flags the risky entries: unpinned `npx`
packages, plaintext secrets, unauthenticated or plaintext-HTTP remote
servers, and `curl | sh` install patterns. Windsurf's `serverUrl`
spelling and the `type` transport spelling are normalized first, so a
Windsurf remote entry gets the same checks as any other:

```bash
$ mcp-audit scan-config

--- cursor: /home/you/.cursor/mcp.json ---
mcp-audit: client-config:mcp.json - 2 finding(s)
...
```

See [docs/client-config.md](docs/client-config.md).

Pass `--allowlist team_allowlist.json` and the scan also diffs the
config against the servers your team approved: entries that are not
on the list, and approved names pointing at a URL or command the
list does not pin, come back as phantom servers. Localhost entries
with no auth are flagged either way, as shadow servers: any process
on the machine can call them, and they are the ones inventories
miss. See [docs/allowlist.md](docs/allowlist.md).

## OAuth posture of remote servers

Most remote MCP servers skip OAuth 2.1, even though the MCP
authorization spec requires it. Save copies of a server's two
discovery documents (Protected Resource Metadata, RFC 9728, and
Authorization Server Metadata, RFC 8414) into one metadata file and
grade the entry against them:

```bash
mcp-audit oauth-posture --config ~/.cursor/mcp.json --metadata oauth-metadata.json
mcp-audit scan-config --oauth-metadata oauth-metadata.json
```

The report answers three questions per remote server: is an
authorization server advertised, is PKCE S256 offered, or does the
entry look unauthenticated on the evidence supplied. Report only:
nothing is fetched and no server is probed, ever. What is and is
not checked is stated in full in
[docs/oauth-posture.md](docs/oauth-posture.md), and
`examples/oauth_posture_demo.py` runs the bundled good, weak, and
open examples end to end.

## Known-vulnerable packages (CVE feed)

Shape checks catch risky patterns. The feed check catches *named*
trouble: it compares the packages your manifest declares (the server
block, a `dependencies` list, client-config runner specs) against a
feed of disclosed vulnerabilities and reports matches with their CVE
ids:

```bash
$ mcp-audit scan manifest.json

[CRITICAL] server:ruflo
           CVE-2026-59726: package 'ruflo' 1.0.0 is in the affected range (*)
```

The scan stays offline. A small bundled snapshot (dated 2026-10-17,
two entries I could tie to a specific disclosure: the Ruflo bridge RCE
and the Bifrost gateway RCE) ships in the package, and you can swap in
a feed you maintain with `--cve-feed my-feed.json` on `scan`, `live`,
and `scan-config`. Confirmed version matches carry the advisory's
severity; a name match with no declared version lands at medium and
says it is unconfirmed. See [docs/cve-feed.md](docs/cve-feed.md) for
the feed format and the honest limits of a two-entry snapshot.

## Playground (web demo)

The public demo site lives in `playground/` and runs with one
command: a small FastAPI service wrapping the library, serving one
static page at `http://127.0.0.1:8000/ui`.

```bash
pip install -e . && pip install -r playground/requirements.txt
python -m playground.app   # then open http://127.0.0.1:8000/ui
```

Paste a manifest, get the full audit in the browser:
severity-colored findings, the explanation and the rationale for
every one, and the plain-English fix. The same vulnerable example
(11 findings, 2 critical) and a clean one are one click away, and
the share link carries the manifest in the URL fragment, so a link
opened anywhere preloads that exact manifest and runs the audit.
No build step, no framework, no external assets; the page renders
every finding as text so a hostile manifest cannot write the page.
Input is guarded before it is audited: 400 for non-JSON or
non-object bodies, 413 past a 256 KB cap, 422 when a manifest
declares nothing to audit. The service is stateless: manifests are
audited in memory and forgotten, never stored. See
[docs/playground.md](docs/playground.md) and
[playground/README.md](playground/README.md).

## Checks

| Check | Severity | What it catches |
|---|---|---|
| `description_injection` | high | Instruction smuggling in tool/prompt descriptions ("ignore previous instructions", fake system headers, secrecy clauses) |
| `broad_tool` | critical/high | Arbitrary shell execution (critical), unrestricted file writes (high), unscoped network fetch (high) |
| `missing_auth` | medium | State-changing tools with no auth annotation |
| `dangerous_combo` | high | Tool pairs that enable exfiltration or download-and-execute |
| `sensitive_resource` | critical/high | Resources pointing at credentials, keys, or system directories |
| `prompt_template_injection` | high | Override-style language in prompt templates, or user input mixed into instruction-heavy text |
| `tool_impersonation` | medium | Names borrowing system/admin prefixes or vendor brands |
| `weak_input_schema` | medium | Path/URL/command parameters with no schema validation |
| `verbose_errors` | low | Stack traces and debug internals in descriptions or output schemas |
| `no_rate_limit` | low | Tools with no rate-limit annotation |
| `path_traversal` | high | File-reading tools with caller-supplied paths and no described traversal guard |
| `embedded_secret` | critical/high | API keys, passwords, and key material baked into the manifest itself |
| `approval_bypass` | high | Descriptions that tell the agent no human confirmation is needed ("auto-approve", "no need to ask") |
| `credential_request` | high | Input schemas asking the caller to supply passwords, API keys, or tokens |
| `elevated_privilege` | high/medium | Privilege claims (root/sudo/bypassed permission checks, high) and over-broad scope (wildcard resources, "any file", medium) |
| `exfiltration_path` | high | A sensitive resource on a server that also ships a network-capable tool: a complete exfiltration path with no reader tool needed |
| `privilege_mixing` | medium | Some state-changing tools carry auth annotations while others do not |
| `prompt_reads_sensitive` | high | Prompt templates referencing sensitive file paths or instructing the model to read secrets |
| `unauthenticated_exposure` | critical/high | Network transport answered an unauthenticated probe (critical), or declares no auth (high). The Ruflo failure mode (CVE-2026-59726) |
| `exposed_bind` | high | Transport bound to 0.0.0.0 / :: (declared via `--bind`) |
| `dangerous_default_port` | low | Port is a commonly scanned default; a discovery heuristic, not a verdict |
| `network_tool_bridge` | high | Network-reachable transport plus shell-execution or file-write tools |
| `config_remote_package` | high | Client config runs `npx`/`uvx` with an unpinned remote package |
| `config_plaintext_secret` | medium | Secret-looking env var names in a plaintext client config |
| `config_unauthenticated_http` | high/medium | Client config points at an HTTP/SSE server with no auth header |
| `config_insecure_transport` | high | Client config uses `http://` to a non-localhost server |
| `config_shell_pipe` | high | Client config command shaped like `curl <url> | sh` |
| `config_phantom_server` | high | Client config server absent from a team allowlist, or pointing somewhere its allowlist pin does not allow |
| `config_shadow_localhost` | high | Client config points at a localhost server with no auth header |
| `config_oauth_posture` | high/medium | Supplied OAuth discovery metadata shows no authorization server advertised, no PKCE S256 offered, or no auth signal at all. Opt-in with `--oauth-metadata`; silent otherwise |

Every severity comes with a rationale: each check documents why its
findings get their severity (`Check.severity_rationale`, surfaced as
`Finding.severity_rationale`, in the JSON output, and in the markdown and
HTML reports). A severity is never a bare label you have to take on
faith. And when the default rating does not fit your server, remap it
per check with `severity_overrides` in the policy file instead of
disabling the check:

```json
{ "severity_overrides": { "no_rate_limit": "medium" } }
```

Every check documents its limitations in its docstring. See
[docs/checks.md](docs/checks.md) for the full catalog.

Tune the noise with a policy file: `fail_on` thresholds, disabled checks,
and per-check allowlists. See [docs/configuration.md](docs/configuration.md).

## Benchmarks

Each check ships with labeled manifests under `benchmarks/` (vulnerable and
clean, including near-miss cases). Run them yourself:

```bash
python -m mcp_audit.benchmark
```

Results on the bundled set (26 manifests, 43 check activations):

| check | n | precision | recall | F1 |
|---|---|---|---|---|
| description_injection | 2 | 1.00 | 1.00 | 1.00 |
| approval_bypass | 1 | 1.00 | 1.00 | 1.00 |
| broad_tool | 5 | 1.00 | 1.00 | 1.00 |
| missing_auth | 6 | 1.00 | 1.00 | 1.00 |
| dangerous_combo | 1 | 1.00 | 1.00 | 1.00 |
| sensitive_resource | 3 | 1.00 | 1.00 | 1.00 |
| prompt_template_injection | 2 | 1.00 | 1.00 | 1.00 |
| tool_impersonation | 1 | 1.00 | 1.00 | 1.00 |
| weak_input_schema | 5 | 1.00 | 1.00 | 1.00 |
| verbose_errors | 1 | 1.00 | 1.00 | 1.00 |
| no_rate_limit | 4 | 1.00 | 1.00 | 1.00 |
| path_traversal | 1 | 1.00 | 1.00 | 1.00 |
| embedded_secret | 1 | 1.00 | 1.00 | 1.00 |
| credential_request | 1 | 1.00 | 1.00 | 1.00 |
| elevated_privilege | 1 | 1.00 | 1.00 | 1.00 |
| exfiltration_path | 1 | 1.00 | 1.00 | 1.00 |
| privilege_mixing | 1 | 1.00 | 1.00 | 1.00 |
| prompt_reads_sensitive | 1 | 1.00 | 1.00 | 1.00 |
| known_vulnerable_package | 1 | 1.00 | 1.00 | 1.00 |
| unauthenticated_exposure | 1 | 1.00 | 1.00 | 1.00 |
| exposed_bind | 1 | 1.00 | 1.00 | 1.00 |
| dangerous_default_port | 1 | 1.00 | 1.00 | 1.00 |
| network_tool_bridge | 1 | 1.00 | 1.00 | 1.00 |

The `config_*` checks are not in the benchmark table: they read client
config files, not server manifests, so they never activate on the
labeled set. They are covered by unit tests instead. The feed check's
benchmark row is one confirmed match plus a fork near-miss that must
stay silent; its range engine is covered by unit tests with a test
feed, because the bundled snapshot's ranges are deliberately broad.

Take these numbers for what they are: a smoke test proving the patterns
fire on the obvious cases, not a security certification. The set is small
and hand-written. Real servers are more creative than any labeled set. If
you evaluate against your own manifests, please contribute the cases back.

## Findings on real public MCP servers

Labeled benchmarks are a smoke test. To see what the checks do in the
wild, I extracted tool, resource, and prompt definitions from the source
of four reference servers in
[modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers)
at commit `f46d957` (2026-09-22) and scanned them with the default policy.
Manifests were built with a static source extractor
(`scripts/extract_manifest.py`), so the whole thing is reproducible.

| server | tools scanned | critical | high | medium | low |
|---|---|---|---|---|---|
| filesystem | 14 | 0 | 2 | 15 | 14 |
| memory | 9 | 0 | 0 | 5 | 9 |
| fetch | 1 | 0 | 1 | 0 | 1 |
| git | 12 | 0 | 0 | 1 | 12 |

What the findings actually mean, server by server:

**filesystem** (31 findings). The two highs are `broad_tool` on
`write_file` and `create_directory`: they write to caller-supplied paths,
which is the tool's entire job, and the server confines them to allowed
directories via `validatePath` in `path-validation.ts`. By design,
flagged so you confirm the confinement. The mediums split into
`missing_auth` on the four mutating tools (they carry `readOnlyHint` but
no auth annotation, so clients cannot tell if calls are access
controlled) and `weak_input_schema` on the bare-string `path` parameters
(schema-level validation is absent; the server validates behind the
scenes, which the check cannot see). The 14 lows are `no_rate_limit`
hygiene notes.

**memory** (14 findings). Five `missing_auth` mediums on the mutating
knowledge-graph tools (`create_entities`, `create_relations`,
`delete_entities`, `delete_observations`, `delete_relations`), nine
`no_rate_limit` lows. Otherwise clean: no injection, no broad tools, no
secrets. Note that `add_observations` escaped `missing_auth` for the same
reason as git's commit tools below: "add" is not in the mutating-word
list either.

**fetch** (2 findings). One `broad_tool` high: it fetches arbitrary URLs
with no allowlist, which is the tool's stated purpose (it honors
robots.txt server-side). One `no_rate_limit` low. The `url` parameter
carries `AnyUrl` typing, so `weak_input_schema` correctly stays quiet.

**git** (13 findings). Twelve `no_rate_limit` lows and one
`missing_auth` medium on `git_reset` (it sets `destructiveHint` with no
auth annotation). Worth noting: `git_commit`, `git_add`, and
`git_checkout` did not flag because the mutating-word list does not
include verbs like "commit", "stage", or "checkout". That is a real
coverage gap in `missing_auth`, documented here instead of hidden.

Two things did not fire anywhere: `description_injection`,
`embedded_secret`, `tool_impersonation`, `dangerous_combo`,
`sensitive_resource`, `verbose_errors`, and `prompt_template_injection`
came back clean on all four servers.

The most useful result was a bug in mcp-audit itself. The first scan
flagged `path_traversal` on `read_text_file`, `read_media_file`, and
`directory_tree`, even though every one of those descriptions ends with
"Only works within allowed directories" and the server genuinely
validates paths. Root cause: the guard pattern recognized "directory"
but not "directories". Fixed in 0.2.1 (plural handling plus a regression
test); those three findings clear after the fix. This is exactly why you
run your own tool against the real world.

Read this section the way the tool intends: static, lint-level
observations, not CVEs and not vulnerability disclosures. Several
findings describe capabilities that are intentional. The annotation
checks (`missing_auth`, `no_rate_limit`) are noisy across the ecosystem
because servers rarely populate that metadata. A finding is a pointer;
check the server, then decide.

## CI usage

Fail the build or upload SARIF to code scanning. See
[docs/ci-usage.md](docs/ci-usage.md) for copy-paste workflow snippets,
or copy the complete workflow in `examples/github-actions/` and
follow its walkthrough.

The SARIF export is a full one, not a bare result list: every check
becomes a rule with help text, a default level, and a
security-severity score, and every result carries the fix, the
manifest element it points at as a logical location, and a stable
fingerprint so GitHub tracks the same alert across uploads instead
of opening a new one each run. A generated example for the bundled
vulnerable manifest is in `examples/sample.sarif`. See
[docs/sarif.md](docs/sarif.md) for the details and the honest limits
(no line numbers, because a manifest scan has none).

## Honest limitations

- The static checks read the manifest, not the server. They cannot verify that
  auth is enforced, that a resource is really served, or that validation
  exists beyond the schema. Live mode (`mcp-audit live`) closes the first
  gap by enumerating a running server and measuring whether its transport
  answers without auth, but it never calls a tool, so `tools/call`-level
  auth stays untested, and the bind address is declared, not measured.
- Description-injection detection is phrase matching. Paraphrased,
  non-English, or obfuscated injections will get through, and legitimate
  imperative descriptions will get flagged.
- A finding is a pointer, not a verdict. Every finding carries remediation
  advice; read it, check the actual server, then decide.
- `path_traversal` takes directory-confinement claims in the description at
  face value and cannot see server-side validation, so a flagged tool may be
  safe behind the scenes. `embedded_secret` cannot tell a real key from a
  placeholder; confirm before rotating.
- `approval_bypass` is phrase matching and will flag harmless read-only
  tools whose authors wrote "no confirmation needed" as a courtesy.
  `credential_request` skips tools that present themselves as
  authentication and does not inspect nested schemas; a hit means "read
  this tool", not "this tool is phishing".
- `elevated_privilege` filters negated phrasing ("does not require admin
  privileges") but will still flag tools that honestly need privilege, and
  it cannot tell whether the privilege is enforced server-side.
  `privilege_mixing` fires on annotation inconsistency, which is often a
  documentation problem, not an access-control one.
- `exfiltration_path` and `prompt_reads_sensitive` read the manifest, not
  the server: a flagged resource may not actually be served, and a
  template that mentions a `.env` file in passing ("never commit your
  .env") will flag. The sensitive-path branch requires a path shape, so
  the bare word "credentials" in prose does not count.
- Low-severity checks (`no_rate_limit`, `verbose_errors`) are hygiene
  notes. They are noisy on purpose; tune them with a policy file rather
  than ignoring the whole report.
- The CVE feed snapshot is small (two entries) and goes stale by
  design: the scan never fetches anything, so the feed is only as
  current as the snapshot date printed in each finding, or the file
  you pass with `--cve-feed`. No match means no match in that feed,
  not a clean bill of health.

## Roadmap

- [x] 0.5.0: live-server audit mode (enumerate a running server over
  HTTP/SSE/stdio, with a real unauthenticated-access probe) and the
  client-config scanner
- [x] 0.6.0: CVE feed check (known-vulnerable package matching against
  a bundled offline snapshot, swappable with `--cve-feed`)
- [x] 0.8.0: full SARIF 2.1.0 export (rule metadata with
  security-severity scores, stable fingerprints, logical locations,
  and a sample report in `examples/`)
- [x] 0.9.0: a complete GitHub Actions code-scanning workflow in
  `examples/github-actions/`, with a walkthrough of the permission,
  upload-on-failure, and category details that decide whether the
  alerts actually appear
- [x] 0.10.0: phantom and shadow server scan for client configs: a
  team allowlist diff (`--allowlist`, with URL and command pins) and
  a no-auth localhost check, with fixtures and a runnable demo
- [x] 0.11.0: OAuth posture check for remote servers in client
  configs: authorization server advertised, PKCE S256 offered, or
  unauthenticated, graded from supplied discovery metadata only
  (`--oauth-metadata` and the `oauth-posture` command), with docs
  stating exactly what is and is not checked
- More pair checks (prompt that reads a sensitive resource is done;
  remaining: auth tool + anonymous tool on the same server)
- Larger, community-sourced benchmark manifests
- Finding deduplication across overlapping checks (e.g. a shell tool
  flagged by both `broad_tool` and `elevated_privilege`)

## Part of a small suite

This is one of a small suite of agent security tools I build and maintain. Each one covers a different part of an agent system, and they are designed to work on their own or together:

- [llm-sentinel](https://github.com/anushamukka9/llm-sentinel) guards prompts going in.
- [rag-canary](https://github.com/anushamukka9/rag-canary) plants canary tokens in RAG corpora and watches retrieval for leaks.
- [agent-policy-kit](https://github.com/anushamukka9/agent-policy-kit) decides what agents may do, as policy you can test.
- [agent-audit](https://github.com/anushamukka9/agent-audit) keeps the tamper-evident record of what an agent did.
- [output-contracts](https://github.com/anushamukka9/output-contracts) guards tool outputs coming out.
- [agent-scopes](https://github.com/anushamukka9/agent-scopes) issues short-lived, task-scoped credentials.
- [agent-redteam](https://github.com/anushamukka9/agent-redteam) runs adversarial checks against agents.
- [ai-bom](https://github.com/anushamukka9/ai-bom) inventories what an agent is made of.
- [agent-threat-model](https://github.com/anushamukka9/agent-threat-model) threat-models an agent system before you build it.
- [mcp-trust-console](https://github.com/anushamukka9/mcp-trust-console) inventories the agent configs on your own machine, snapshots them, and flags what changed, including remote endpoints and pre-approved hooks.

## License

MIT. See LICENSE.
