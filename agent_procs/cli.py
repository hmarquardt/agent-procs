"""CLI entry point for agent-procs."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import __version__
from .audit import (
    collect_audit_report,
    format_audit_text,
    format_list_text,
    format_status_text,
    prune_registry,
)
from .registry import verify_registry_readonly
from .supervisor import run_attached_supervisor, run_supervised

EXIT_CODES_EPILOG = """exit codes:
  0     success (or read-only command completed cleanly)
  2     invalid CLI arguments
  124   deadline exceeded (owned process tree terminated)
  125   owner/parent process disappeared (owned process tree terminated)
  127   command executable could not be started
  128+N interrupted by signal N (e.g. 130=SIGINT, 143=SIGTERM)
"""


def _parse_ports(raw: str | None) -> list[int]:
    if not raw:
        return []
    out: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if 0 < val < 65536:
                out.append(val)
    return out


def _default_retain_days() -> float:
    raw = os.environ.get("AGENT_PROCS_RETAIN_DAYS", "7")
    try:
        return max(0.0, float(raw))
    except ValueError:
        return 7.0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-procs",
        description="Local, vendor-neutral agent process & resource lifecycle utility.",
        epilog=EXIT_CODES_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"agent-procs {__version__}")
    p.add_argument("--state-dir", help="Override registry directory (default: ~/.local/state/agent-procs)")
    sub = p.add_subparsers(dest="command", required=True)

    # run
    pr = sub.add_parser("run", help="Launch and supervise an owned command in an isolated process group.")
    pr.add_argument("--timeout", type=float, default=300.0, help="Deadline in seconds (0 disables deadline). Default: 300.")
    pr.add_argument("--grace", type=float, default=4.0, help="Graceful SIGTERM wait before SIGKILL (seconds). Default: 4.")
    pr.add_argument("--agent", help="Agent label (e.g., antigravity, cline, opencode, codex, cli).")
    pr.add_argument("--project", help="Project path/name for ownership attribution (default: cwd).")
    pr.add_argument("--type", dest="resource_type", default="command", help="Resource type label.")
    pr.add_argument("--run-id", help="Explicit run ID (auto-generated with 128-bit entropy if omitted).")
    pr.add_argument("--temp-path", action="append", default=[], help="Owned temp dir inside system temp root containing run_id.")
    pr.add_argument("--ports", help="Comma-separated declared listening ports.")
    pr.add_argument("--cwd", help="Working directory for the supervised command.")
    pr.add_argument("--no-watch-owner", action="store_true", help="Do not terminate if parent shell exits.")
    pr.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (prefix with --).")

    # list
    pl = sub.add_parser("list", help="List registered resources (strictly read-only).")
    pl.add_argument("--all", action="store_true", help="Include terminal/completed runs.")
    pl.add_argument("--json", action="store_true", help="Output JSON.")

    # status
    ps = sub.add_parser("status", help="Summarize current resource usage and ownership (strictly read-only).")
    ps.add_argument("--min-age-mins", type=int, default=30, help="Age threshold for orphan heuristics. Default: 30.")

    # audit
    pa = sub.add_parser("audit", help="Detect potentially abandoned resources (strictly read-only).")
    pa.add_argument("--min-age-mins", type=int, default=30, help="Age threshold for orphan heuristics. Default: 30.")

    # report
    prep = sub.add_parser("report", help="Produce machine-readable JSON report (strictly read-only).")
    prep.add_argument("--min-age-mins", type=int, default=30, help="Age threshold for orphan heuristics. Default: 30.")
    prep.add_argument("--pretty", action="store_true", help="Pretty-print JSON.")

    # verify-registry
    pv = sub.add_parser("verify-registry", help="Check registry permissions, symlinks, and schema integrity (read-only).")
    pv.add_argument("--json", action="store_true", help="Output JSON.")

    # prune
    ppr = sub.add_parser("prune", help="Remove old terminal/dead registry files only (never signals processes).")
    ppr.add_argument("--older-than-days", type=float, default=_default_retain_days(), help="Age cutoff in days (or AGENT_PROCS_RETAIN_DAYS). Default: 7.")
    ppr.add_argument("--include-corrupt", action="store_true", help="Also delete old malformed non-symlink JSON files.")
    ppr.add_argument("--dry-run", action="store_true", help="Show what would be removed without deleting anything.")
    ppr.add_argument("--json", action="store_true", help="Output JSON.")

    # internal attached supervisor for thin JS adapters
    psup = sub.add_parser("_supervise-attached", help=argparse.SUPPRESS)
    psup.add_argument("--run-id", required=True)
    psup.add_argument("--owner-pid", type=int, required=True)
    psup.add_argument("--owner-lstart")
    psup.add_argument("--resource-type", default="browser:automation")
    psup.add_argument("--project", default=os.getcwd())
    psup.add_argument("--agent")
    psup.add_argument("--timeout", type=float, default=300.0)
    psup.add_argument("--grace", type=float, default=4.0)
    psup.add_argument("--summary", default="attached-browser")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else None

    if args.command == "run":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("run requires a command after --")
        return run_supervised(
            cmd,
            timeout_seconds=args.timeout,
            grace_seconds=args.grace,
            agent=args.agent,
            project=args.project,
            resource_type=args.resource_type,
            run_id=args.run_id,
            temp_paths=args.temp_path,
            ports=_parse_ports(args.ports),
            watch_owner=not args.no_watch_owner,
            cwd=args.cwd,
            state_dir=state_dir,
        )

    if args.command == "list":
        if args.json:
            from .registry import list_runs_readonly
            valid, issues = list_runs_readonly(state_dir)
            print(json.dumps({"runs": valid, "issues": issues}, indent=2))
        else:
            print(format_list_text(state_dir, show_all=args.all))
        return 0

    if args.command == "status":
        rep = collect_audit_report(state_dir=state_dir, min_age_minutes=args.min_age_mins)
        print(format_status_text(rep))
        return 0

    if args.command == "audit":
        rep = collect_audit_report(state_dir=state_dir, min_age_minutes=args.min_age_mins)
        print(format_audit_text(rep))
        return 0

    if args.command == "report":
        rep = collect_audit_report(state_dir=state_dir, min_age_minutes=args.min_age_mins)
        print(json.dumps(rep, indent=2 if args.pretty else None))
        return 0

    if args.command == "verify-registry":
        res = verify_registry_readonly(state_dir=state_dir)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "OK" if res["healthy"] else "ISSUES FOUND"
            print(f"agent-procs verify-registry: {status} ({res['valid_runs']} valid run(s), {len(res['directory_issues'])} dir issue(s), {len(res['file_issues'])} file issue(s), {len(res['stray_tmp_files'])} stray tmp)")
            for d in res["directory_issues"]:
                print(f"  DIR  {d['path']}: {d['error']}")
            for f in res["file_issues"]:
                print(f"  FILE {f['file']}: {f['error']}")
        return 0 if res["healthy"] else 1

    if args.command == "prune":
        res = prune_registry(
            state_dir=state_dir,
            older_than_days=args.older_than_days,
            include_corrupt=args.include_corrupt,
            dry_run=args.dry_run,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            mode = "DRY RUN" if res["dry_run"] else "PRUNED"
            print(
                f"agent-procs prune ({mode}, older_than={res['older_than_days']}d): "
                f"{len(res['pruned_runs'])} run(s), {len(res['pruned_corrupt'])} corrupt, "
                f"{len(res['pruned_locks'])} lock(s); skipped {len(res['skipped_live'])} live, "
                f"{len(res['skipped_recent'])} recent."
            )
        return 0

    if args.command == "_supervise-attached":
        return run_attached_supervisor(
            run_id=args.run_id,
            owner_pid=args.owner_pid,
            owner_lstart=args.owner_lstart,
            resource_type=args.resource_type,
            project=args.project,
            agent=args.agent,
            timeout_seconds=args.timeout,
            grace_seconds=args.grace,
            command_summary=args.summary,
            state_dir=state_dir,
        )

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
