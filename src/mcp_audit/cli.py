"""Command-line interface: mcp-audit scan manifest.json"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, audit_server
from .allowlist import load_allowlist
from .checks import default_checks
from .checks.known_vulnerable_package import KnownVulnerablePackageCheck
from .client_config import (
    load_config_file,
    normalize_servers,
    scan_client_config,
    scan_discovered_configs,
)
from .cve_feed import load_feed
from .live import (
    LiveAuditError,
    LiveTarget,
    live_audit,
    parse_command,
    parse_env,
    parse_headers,
)
from .oauth_posture import assess_config_servers, format_postures, load_metadata_file
from .policy import AuditPolicy
from .report import _FORMATS, format_report


def _load_manifest(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    return data


def _load_checks(cve_feed_path: str | None) -> list | None:
    """Default checks, or defaults with the CVE check fed from a file.

    Returns None when no --cve-feed was passed, which audit_server reads
    as "use the defaults" (bundled feed snapshot included).
    """
    if not cve_feed_path:
        return None
    feed = load_feed(cve_feed_path)
    checks = [c for c in default_checks() if c.id != "known_vulnerable_package"]
    checks.append(KnownVulnerablePackageCheck(feed))
    return checks


def _load_policy(path: str | None, fail_on: str | None) -> AuditPolicy:
    if path:
        with open(path, encoding="utf-8") as fh:
            policy = AuditPolicy.from_dict(json.load(fh))
    else:
        policy = AuditPolicy()
    if fail_on:
        policy.fail_on = fail_on
    return policy


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        manifest = _load_manifest(args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read manifest: {exc}", file=sys.stderr)
        return 2
    try:
        policy = _load_policy(args.config, args.fail_on)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read policy config: {exc}", file=sys.stderr)
        return 2
    try:
        checks = _load_checks(args.cve_feed)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read CVE feed: {exc}", file=sys.stderr)
        return 2

    report = audit_server(manifest, checks=checks, policy=policy)

    print(format_report(report, args.format))

    if not policy.passes(report):
        print(
            f"\nFAILED: findings at or above '{policy.fail_on}' severity.",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_live(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.config, args.fail_on)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read policy config: {exc}", file=sys.stderr)
        return 2
    try:
        checks = _load_checks(args.cve_feed)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read CVE feed: {exc}", file=sys.stderr)
        return 2
    try:
        headers = parse_headers(args.header)
        env = parse_env(args.env)
        target = LiveTarget(
            url=args.url,
            command=parse_command(args.command) if args.command else [],
            headers=headers,
            env=env,
            bind=args.bind,
            timeout=args.timeout,
        )
        report = live_audit(target, checks=checks, policy=policy)
    except LiveAuditError as exc:
        print(f"error: live audit failed: {exc}", file=sys.stderr)
        return 2

    print(format_report(report, args.format))

    if not policy.passes(report):
        print(
            f"\nFAILED: findings at or above '{policy.fail_on}' severity.",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_scan_config(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args.config, args.fail_on)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read policy config: {exc}", file=sys.stderr)
        return 2

    try:
        config_checks = _load_checks(args.cve_feed)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read CVE feed: {exc}", file=sys.stderr)
        return 2

    oauth_metadata = None
    if getattr(args, "oauth_metadata", None):
        try:
            oauth_metadata = load_metadata_file(args.oauth_metadata)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: cannot read OAuth metadata: {exc}", file=sys.stderr)
            return 2

    allowlist = None
    if args.allowlist:
        try:
            allowlist = load_allowlist(args.allowlist)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: cannot read allowlist: {exc}", file=sys.stderr)
            return 2

    if args.path:
        try:
            report = scan_client_config(
                args.path,
                checks=config_checks,
                policy=policy,
                allowlist=allowlist,
                oauth_metadata=oauth_metadata,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: cannot read {args.path}: {exc}", file=sys.stderr)
            return 2
        jobs = [("config", args.path, report)]
    else:
        try:
            jobs = scan_discovered_configs(
                checks=config_checks,
                policy=policy,
                allowlist=allowlist,
                oauth_metadata=oauth_metadata,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: cannot read a discovered config: {exc}", file=sys.stderr)
            return 2
        if not jobs:
            print("no MCP client configs found in the usual locations.")
            print("Pass --path to scan a specific file.")
            return 0

    failed = False
    for source, path, report in jobs:
        print(f"--- {source}: {path} ---")
        print(format_report(report, args.format))
        print()
        if not policy.passes(report):
            failed = True
    if failed:
        print(
            f"\nFAILED: findings at or above '{policy.fail_on}' severity.",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_oauth_posture(args: argparse.Namespace) -> int:
    try:
        metadata = load_metadata_file(args.metadata)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read OAuth metadata: {exc}", file=sys.stderr)
        return 2
    try:
        config = load_config_file(args.config)
        servers = normalize_servers(config, "oauth-posture")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot read {args.config}: {exc}", file=sys.stderr)
        return 2
    postures = assess_config_servers(servers, metadata)
    if args.format == "json":
        print(json.dumps([p.to_dict() for p in postures], indent=2))
    else:
        print(format_postures(postures))
    weak = {"unauthenticated", "oauth_without_pkce_s256", "no_oauth_signal"}
    if any(p.verdict in weak for p in postures):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Audit an MCP server manifest for security issues.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Audit a manifest file.")
    scan.add_argument("manifest", help="Path to the server manifest JSON file.")
    scan.add_argument(
        "--format",
        choices=list(_FORMATS),
        default="table",
        help="Output format (default: table).",
    )
    scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "never"],
        default=None,
        help="Exit 1 if any finding meets this severity (default: high).",
    )
    scan.add_argument(
        "--config",
        default=None,
        help="Path to a JSON policy file (fail_on, disabled_checks, allowlist).",
    )
    scan.add_argument(
        "--cve-feed",
        default=None,
        help="Path to a CVE feed JSON file for the known_vulnerable_package "
        "check. Defaults to the bundled snapshot; the scan stays offline "
        "either way.",
    )
    scan.set_defaults(func=cmd_scan)

    live = sub.add_parser(
        "live",
        help="Audit a running MCP server (HTTP/SSE or stdio).",
        description=(
            "Connect to a running MCP server, enumerate its tools, resources, "
            "and prompts over the live protocol, and audit what it actually "
            "exposes. The auth probe is real: an unauthenticated tools/list "
            "is attempted first."
        ),
    )
    target_group = live.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--url",
        default=None,
        help="HTTP(S) URL of the MCP endpoint (streamable HTTP or SSE).",
    )
    target_group.add_argument(
        "--command",
        default=None,
        help="Shell-style command launching the server over stdio, e.g. 'python server.py'.",
    )
    live.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'Name: Value'",
        help="HTTP header to send (repeatable). Used after the "
        "unauthenticated probe when the server requires auth.",
    )
    live.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Environment variable for a --command server (repeatable).",
    )
    live.add_argument(
        "--bind",
        default=None,
        help="How the server binds (e.g. 0.0.0.0 or 127.0.0.1). Declared, "
        "not measured: a probe cannot see a bind address from outside.",
    )
    live.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for server responses (default: 10).",
    )
    live.add_argument(
        "--format",
        choices=list(_FORMATS),
        default="table",
        help="Output format (default: table).",
    )
    live.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "never"],
        default=None,
        help="Exit 1 if any finding meets this severity (default: high).",
    )
    live.add_argument(
        "--config",
        default=None,
        help="Path to a JSON policy file (fail_on, disabled_checks, allowlist).",
    )
    live.add_argument(
        "--cve-feed",
        default=None,
        help="Path to a CVE feed JSON file for the known_vulnerable_package "
        "check. Defaults to the bundled snapshot; the scan stays offline "
        "either way.",
    )
    live.set_defaults(func=cmd_live)

    scfg = sub.add_parser(
        "scan-config",
        help="Scan MCP client configs (Claude Desktop, Cursor, Windsurf, Claude Code).",
        description=(
            "Read MCP client config files and flag risky server entries: "
            "unpinned remote packages, plaintext secrets, unauthenticated "
            "HTTP servers, plaintext HTTP off localhost, piped "
            "download-to-shell commands, servers missing from a team "
            "allowlist, and localhost servers with no auth."
        ),
    )
    scfg.add_argument(
        "--path",
        default=None,
        help="Config file to scan. Defaults to auto-discovering the usual "
        "Claude Desktop / Cursor / Windsurf / Claude Code locations, "
        "including project configs (.cursor/mcp.json, .mcp.json).",
    )
    scfg.add_argument(
        "--format",
        choices=list(_FORMATS),
        default="table",
        help="Output format (default: table).",
    )
    scfg.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "never"],
        default=None,
        help="Exit 1 if any finding meets this severity (default: high).",
    )
    scfg.add_argument(
        "--config",
        default=None,
        help="Path to a JSON policy file (fail_on, disabled_checks, allowlist).",
    )
    scfg.add_argument(
        "--cve-feed",
        default=None,
        help="Path to a CVE feed JSON file for the known_vulnerable_package "
        "check. Defaults to the bundled snapshot; the scan stays offline "
        "either way.",
    )
    scfg.add_argument(
        "--oauth-metadata",
        default=None,
        help="Path to an OAuth metadata JSON file mapping server names "
        "to saved copies of their Protected Resource and Authorization "
        "Server discovery documents. When given, config_oauth_posture "
        "grades each remote entry against them. Report only: nothing "
        "is fetched or probed, ever.",
    )
    scfg.add_argument(
        "--allowlist",
        default=None,
        help="Path to a team allowlist JSON file. When given, config "
        "entries that are not on the list (or that point somewhere the "
        "list does not pin) are flagged by config_phantom_server. "
        "Without one, that check stays silent.",
    )
    scfg.set_defaults(func=cmd_scan_config)

    oauth = sub.add_parser(
        "oauth-posture",
        help="Grade remote servers' OAuth posture from supplied discovery metadata.",
        description=(
            "Read a client config plus a metadata file holding saved "
            "copies of each remote server's OAuth discovery documents "
            "(RFC 9728 and RFC 8414), and report per server: is an "
            "authorization server advertised, is PKCE S256 offered, "
            "or does the entry look unauthenticated. Report only: "
            "this command never fetches a document and never probes "
            "a server."
        ),
    )
    oauth.add_argument("--config", required=True, help="Path to the MCP client config file.")
    oauth.add_argument(
        "--metadata",
        required=True,
        help="Path to the OAuth metadata JSON file (server name to saved discovery documents).",
    )
    oauth.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table).",
    )
    oauth.set_defaults(func=cmd_oauth_posture)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
