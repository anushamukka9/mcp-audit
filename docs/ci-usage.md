# CI usage

Audit your MCP server on every pull request. Two patterns work well.
For the SARIF pattern there is also a complete, ready to copy workflow
in `examples/github-actions/`, with a walkthrough of the setup and the
mistakes that stop alerts from appearing. Start there if you want the
whole thing at once; the snippets below are the short version.

## Fail the build on new issues

```yaml
- name: Audit MCP manifest
  run: |
    pip install mcp-audit
    mcp-audit scan path/to/manifest.json --fail-on high
```

The step exits 1 when any finding meets the threshold, which fails the job.
Start with `--fail-on high` (or `never` for a first run on an existing
server), then tighten it as you clear the backlog.

## Upload SARIF to code scanning

```yaml
- name: Audit MCP manifest
  run: |
    pip install mcp-audit
    mcp-audit scan path/to/manifest.json --format sarif --fail-on never > mcp-audit.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: mcp-audit.sarif
```

Findings show up under the repository's Security tab, next to your other
code-scanning alerts. Critical and high findings map to SARIF `error`,
medium to `warning`, low to `note`. Each rule carries a security-severity
score for ranking, each result carries the fix and a stable fingerprint
so repeat uploads track the same alert instead of duplicating it, and
`examples/sample.sarif` in the repo shows the exact output shape. See
[sarif](sarif.md) for what is in the file and what it cannot claim.

## Keep a policy file in the repo

Check a `mcp-audit-policy.json` into the server repo and reference it from
CI so allowlist decisions are reviewed like code:

```yaml
mcp-audit scan manifest.json --config mcp-audit-policy.json --fail-on high
```

See [configuration](configuration.md) for the file format.
