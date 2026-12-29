"""WarderBox CLI — view audit logs and stats from the command line."""

from __future__ import annotations

import argparse
import json
import sys

from warderbox.logger import ActionLogger, AuditKeyError
from warderbox.policy import validate_policy

_CONTROL = {i: f"\\x{i:02x}" for i in [*range(0x20), *range(0x7F, 0xA0)]}
_CONTROL.update({ord("\n"): "\\n", ord("\t"): "\\t", ord("\r"): "\\r"})


def _safe(value: object) -> str:
    """Text from the log, with control characters shown as escapes: an entry
    must not be able to move the cursor, recolor or rewrite the terminal."""
    return str(value).translate(_CONTROL)


def _warn_unverified(logger: ActionLogger) -> None:
    report = logger.verify_report()
    if not report["ok"]:
        print(
            f"WARNING: audit log does not verify ({_safe(report['reason'])}); "
            f"entries shown may be altered or forged. Run 'warderbox verify'.",
            file=sys.stderr,
        )


def cmd_stats(args: argparse.Namespace) -> None:
    logger = ActionLogger(args.db)
    _warn_unverified(logger)
    s = logger.stats()
    print(f"Total actions:  {s['total']}")
    print(f"Blocked:        {s['blocked']}")
    print(f"Errors:         {s['errors']}")
    print(f"Total cost:     ${s['total_cost']:.2f}")
    # json.dumps already escapes control characters.
    print(f"Top tools:      {json.dumps(s['by_tool'], indent=2)}")
    logger.close()


def cmd_logs(args: argparse.Namespace) -> None:
    logger = ActionLogger(args.db)
    _warn_unverified(logger)
    rows = logger.query(
        tool_name=args.tool,
        blocked_only=args.blocked,
        limit=args.limit,
    )
    for row in rows:
        status = "BLOCKED" if row["blocked"] else "OK"
        risk = row.get("risk", "?")
        cost = row.get("cost", 0)
        tool = _safe(row["tool_name"])
        if row.get("fallback_tool"):
            tool = f"{tool} -> {_safe(row['fallback_tool'])}"
        args_text = _safe((row["args"] or "")[:80])
        print(f"[{status}] {tool} | risk={_safe(risk)} cost=${cost:.2f} | {args_text}")
        if row.get("block_reason"):
            print(f"         reason: {_safe(row['block_reason'])}")
        if row.get("error"):
            print(f"         error: {_safe(row['error'])}")
    logger.close()


def cmd_verify(args: argparse.Namespace) -> None:
    """Exit 0 if the audit log verifies, 1 if it does not."""
    anchor = None
    if args.anchor:
        with open(args.anchor) as f:
            anchor = json.load(f)
    logger = ActionLogger(args.db)
    try:
        report = logger.verify_report(anchor)
    finally:
        logger.close()
    kind = "keyed" if report["keyed"] else "unkeyed"
    if report["ok"]:
        extra = ", matches the anchor" if anchor else ""
        print(f"OK: {report['entries']} entries verify ({kind}{extra})")
        return
    print(f"FAILED: {_safe(report['reason'])} ({kind})", file=sys.stderr)
    sys.exit(1)


def cmd_export(args: argparse.Namespace) -> None:
    logger = ActionLogger(args.db)
    count = logger.export_json(args.output)
    print(f"Exported {count} records to {args.output}")
    logger.close()


def cmd_policies(args: argparse.Namespace) -> None:
    """The policies that decided the logged actions: what to review."""
    logger = ActionLogger(args.db)
    try:
        policies = logger.policies()
    finally:
        logger.close()
    if args.show:
        matches = [p for p in policies if p["hash"].startswith(args.show)]
        if len(matches) != 1:
            print(
                f"No policy matches {args.show!r}" if not matches
                else f"{args.show!r} matches {len(matches)} policies; give more of the hash",
                file=sys.stderr,
            )
            sys.exit(1)
        print(json.dumps(matches[0]["policy"], indent=2, sort_keys=True))
        return
    if not policies:
        print("No policies recorded yet.")
        return
    for p in policies:
        print(f"{p['hash']}  first entry #{p['first_seq']}  {p['entries']} entries")


def cmd_validate(args: argparse.Namespace) -> None:
    issues = validate_policy(args.policy_file)
    if not issues:
        print(f"Policy file is valid: {args.policy_file}")
    else:
        print(f"Issues found in {args.policy_file}:")
        for issue in issues:
            print(f"  - {issue}")
        sys.exit(1)


def cmd_dashboard(args: argparse.Namespace) -> None:
    from warderbox import WarderBox
    from warderbox.dashboard import start_dashboard

    # The CLI dashboard only reads the audit log; it does not write, so a
    # keyless read is safe even when the producer used an audit key.
    shield = WarderBox(db_path=args.db, require_audit_key=False)
    loaded = shield.load_history_from_db()
    if shield._logger is not None:
        _warn_unverified(shield._logger)

    print(f"WarderBox Dashboard: http://127.0.0.1:{args.port} ({loaded} actions from {args.db})")
    start_dashboard(shield, port=args.port, background=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="warderbox",
        description="WarderBox — audit logs and stats for AI agent actions",
    )
    parser.add_argument("--db", default="warderbox.db", help="Path to SQLite database")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("stats", help="Show action statistics")

    logs_p = sub.add_parser("logs", help="View action logs")
    logs_p.add_argument("--tool", help="Filter by tool name")
    logs_p.add_argument("--blocked", action="store_true", help="Show only blocked actions")
    logs_p.add_argument("--limit", type=int, default=50, help="Max rows to show")

    verify_p = sub.add_parser(
        "verify", help="Check the audit log's hash chain (key from WARDERBOX_AUDIT_KEY)"
    )
    verify_p.add_argument(
        "--anchor", metavar="FILE", help="JSON from audit_head() saved outside the agent's reach"
    )

    export_p = sub.add_parser("export", help="Export logs to JSON")
    export_p.add_argument("output", help="Output JSON file path")

    policies_p = sub.add_parser(
        "policies", help="List the policies recorded in the audit log"
    )
    policies_p.add_argument("--show", metavar="HASH", help="Print one policy (hash or prefix)")

    validate_p = sub.add_parser("validate", help="Validate a policy file")
    validate_p.add_argument("policy_file", help="Path to policy YAML/JSON file")

    dashboard_p = sub.add_parser("dashboard", help="Start web dashboard")
    dashboard_p.add_argument("--port", type=int, default=8080, help="Port (default 8080)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    try:
        _run(args)
    except AuditKeyError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


def _run(args: argparse.Namespace) -> None:
    commands = {
        "stats": cmd_stats,
        "logs": cmd_logs,
        "verify": cmd_verify,
        "export": cmd_export,
        "policies": cmd_policies,
        "validate": cmd_validate,
        "dashboard": cmd_dashboard,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
