# SARIF output

SARIF is the format code scanning tools speak. Export an audit as
SARIF and the findings stop living in a CI log nobody reopens: they
show up as alerts in the GitHub Security tab, next to CodeQL and
Dependabot, where they can be triaged, assigned, and tracked over
time.

```bash
mcp-audit scan manifest.json --format sarif --fail-on never > mcp-audit.sarif
```

Then upload it (see [ci-usage](ci-usage.md) for the full workflow):

```yaml
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: mcp-audit.sarif
```

A ready-made example sits in `examples/sample.sarif`: the SARIF for
the bundled `examples/vulnerable_manifest.json`, so you can see the
exact shape before you wire up your own pipeline.

## What is in the file

The export is SARIF 2.1.0, and it uses more of the format than a bare
list of results:

- **Rules.** One rule per check, not just per finding. Each rule
  carries the check description, the severity rationale as help text,
  a default level, and a `security-severity` score (critical 9.5,
  high 8.0, medium 5.0, low 2.0) that GitHub uses to rank alerts.
- **Results.** Each result points back to its rule by id and index,
  and its message includes the fix, not just the problem. The full
  remediation and rationale also ride along in `properties`, so a
  consumer that renders properties loses nothing.
- **Locations, honestly.** A finding target like `tool:run_shell` is
  an element of a manifest, not a line in a file. The result puts the
  target in `logicalLocations` and lists the scanned manifest itself
  as the run artifact. Nothing is dressed up as a file path or a line
  number the scan never had.
- **Fingerprints.** Every result carries a stable partial
  fingerprint, a hash of check, target, and title. The same finding
  hashes the same way on every run, which is how code scanning tells
  a still-open alert from a new one across uploads.
- **Run properties.** The run records the manifest name and the
  severity counts, so a SARIF viewer can summarize the scan without
  recounting results.

Severity maps to SARIF levels the way you would expect: critical and
high are `error`, medium is `warning`, low is `note`.

## Honest limitations

- There are no line numbers, because a manifest scan has none. If you
  need line-precise alerts, that is a different tool reading source
  code, not a manifest.
- Custom checks passed to `audit_server` in Python get a synthesized
  rule built from their first finding. It resolves correctly, but the
  help text is thinner than a built-in check's.
- GitHub may warn that the artifact named in the run is not a file in
  your repository when the manifest name is a server name rather than
  a path. The alert still lands; the warning is about preview links,
  not about the finding.
