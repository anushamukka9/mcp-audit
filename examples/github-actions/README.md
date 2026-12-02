# GitHub Actions: code scanning walkthrough

The workflow in this folder (`mcp-audit.yml`) is the one I run myself:
audit a manifest on every pull request, upload the findings as SARIF,
and let GitHub code scanning track them as alerts in the Security tab.
This page walks through setting it up and through the three mistakes
that make it look like it works when it does not.

## Set it up

1. Copy `mcp-audit.yml` to `.github/workflows/mcp-audit.yml` in the
   repository that holds your MCP server.
2. In the scan step, change `manifest.json` to the path of your
   manifest. If you build your manifest from a running server instead,
   generate it in a step before the scan and point the scan at the
   generated file.
3. Open a pull request. The job runs, and the findings appear under
   **Security, Code scanning alerts**, usually within a minute or two
   of the job finishing.

That is the whole setup. Everything below is about the parts people
get wrong.

## The three mistakes that stop alerts from appearing

**1. The upload step gets a 403.** Code scanning writes need the
`security-events: write` permission, and the default token permissions
in many repositories do not include it. The workflow sets it at the
top level:

```yaml
permissions:
  contents: read
  security-events: write
```

If your organization restricts workflow permissions, an admin has to
allow this. No permission, no alerts, and the failure is easy to miss
because it shows up in the upload step, not the scan step.

**2. The SARIF never uploads because the scan step failed.** A step
that exits non-zero stops the job, and later steps are skipped by
default. That is exactly backwards for a scanner: the runs you most
want in code scanning are the ones with serious findings. The workflow
handles it with three pieces working together:

- the scan step runs with `continue-on-error: true` and an `id`, so
  the job continues and the step outcome is recorded;
- the upload step runs with `if: always()`, so it uploads whatever
  SARIF the scan produced;
- a final gate step checks `steps.audit.outcome` and exits 1 when the
  scan failed, so the job still goes red.

Drop any one of the three and you get either missing alerts or a
permanently green job. Both look fine at a glance.

**3. Two scans share one category.** Code scanning groups uploads by
category. If you audit two manifests (or run mcp-audit next to CodeQL)
without distinct categories, the uploads overwrite each other's alert
tracking and alerts flap open and closed. Give every scan its own
`category`, like the workflow does with `category: mcp-audit`.

## Variations

- **Report only, never fail the job.** Change the scan step to
  `--fail-on never` and delete the gate step. Alerts still upload;
  the job stays green. A good first week on an existing server.
- **Several manifests.** Repeat the scan and upload steps once per
  manifest, with a different output file and a different category
  each time (`category: mcp-audit-orders`, `category: mcp-audit-files`).
- **A policy file.** If you keep a `mcp-audit-policy.json` in the repo
  (see [configuration](../../docs/configuration.md)), add
  `--config mcp-audit-policy.json` to the scan step so allowlist
  decisions are reviewed like code.
- **Fork pull requests.** Code scanning uploads from forks run with a
  read-only token, so the upload step cannot write alerts for fork
  PRs. The scan and the gate still work; the alerts land on the next
  run from a branch in the repository itself. This is a GitHub
  restriction, not a workflow bug.

## Honest limitations

- The alerts carry no line numbers, because a manifest scan has none.
  Each alert points at the manifest element (a tool, a resource) as a
  logical location. See [sarif.md](../../docs/sarif.md).
- The weekly scheduled run only helps if you also bump the pinned
  mcp-audit version from time to time. Dependabot can open those
  bumps for you; add `pip` to your dependabot ecosystems.
- Code scanning is free for public repositories. For private
  repositories it needs GitHub Advanced Security. The SARIF file is
  still produced either way, and you can keep it as a build artifact
  instead of uploading it.
