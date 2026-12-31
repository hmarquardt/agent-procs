"""Strictly read-only resource listing, status, watchdog audit, JSON report, and non-destructive prune.

Audit/status/list/report NEVER signal processes or mutate registry files.
Prune NEVER signals processes and REFUSES to remove any record with live verified processes.
"""

from __future__ import annotations

import os
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .procinfo import (
    _comm_matches,
    get_memory_snapshot,
    get_proc_cwd,
    get_proc_fd_summary,
    list_user_processes,
    normalize_lstart,
    verify_pid_identity,
)
from .registry import (
    SCHEMA_VERSION,
    TERMINAL_STATES,
    get_locks_dir,
    get_runs_dir,
    list_runs_readonly,
    utc_now_iso,
)

CLASS_ACTIVE_OWNED = "Active and owned"
CLASS_EXPIRED_OWNED = "Expired and owned"
CLASS_POTENTIALLY_ORPHANED = "Potentially orphaned"
CLASS_UNCLASSIFIED = "Unclassified"

AUTOMATION_PROFILE_MARKERS = (
    "playwright_chromiumdev_profile",
    "puppeteer_dev_chrome_profile",
    "agent-procs-",
)


def _format_age(seconds: int | None) -> str:
    if seconds is None:
        return "unknown"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins}m"
    if mins:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def _evaluate_registry(
    state_dir: Path | None,
    by_pid: dict[int, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[int]]:
    valid_runs, file_issues = list_runs_readonly(state_dir)
    now = time.time()
    owned_findings: list[dict[str, Any]] = []
    stale_entries: list[dict[str, Any]] = []
    claimed_pids: set[int] = set()

    for rec in valid_runs:
        state = rec.get("state")
        run_id = rec.get("run_id")
        pid = rec.get("pid")
        lstart = normalize_lstart(rec.get("start_time"))
        comm = rec.get("comm")
        deadline_epoch = rec.get("deadline_epoch")
        owner_pid = rec.get("owner_pid")
        owner_lstart = normalize_lstart(rec.get("owner_start_time"))
        owner_comm = rec.get("owner_comm")
        sup_pid = rec.get("supervisor_pid")
        sup_lstart = normalize_lstart(rec.get("supervisor_start_time"))
        sup_comm = rec.get("supervisor_comm")

        live_root = bool(
            isinstance(pid, int)
            and lstart
            and pid in by_pid
            and not by_pid[pid]["stat"].startswith("Z")
            and normalize_lstart(by_pid[pid]["start_time"]) == lstart
            and _comm_matches(comm, by_pid[pid].get("comm_base"))
        )
        pid_reused = bool(
            isinstance(pid, int)
            and lstart
            and pid in by_pid
            and not live_root
        )
        live_attached = []
        for item in rec.get("owned_pids") or []:
            apid = item.get("pid")
            alstart = normalize_lstart(item.get("start_time"))
            acomm = item.get("comm")
            if (
                isinstance(apid, int)
                and alstart
                and apid in by_pid
                and not by_pid[apid]["stat"].startswith("Z")
                and normalize_lstart(by_pid[apid]["start_time"]) == alstart
                and _comm_matches(acomm, by_pid[apid].get("comm_base"))
            ):
                live_attached.append(apid)
                claimed_pids.add(apid)

        any_live = live_root or bool(live_attached)
        if live_root and isinstance(pid, int):
            claimed_pids.add(pid)

        if state in TERMINAL_STATES and not any_live:
            stale_entries.append({
                "run_id": run_id,
                "state": state,
                "reason": "completed_or_terminal",
                "pid": pid,
                "ended_at": rec.get("ended_at"),
                "agent": rec.get("agent"),
                "project": rec.get("project"),
            })
            continue

        if not any_live:
            reason = "pid_reused" if pid_reused else "pid_not_running"
            stale_entries.append({
                "run_id": run_id,
                "state": state,
                "reason": reason,
                "pid": pid,
                "recorded_start_time": lstart,
                "live_start_time": by_pid[pid]["start_time"] if pid_reused and pid in by_pid else None,
                "agent": rec.get("agent"),
                "project": rec.get("project"),
            })
            continue

        expired_reasons: list[str] = []
        if deadline_epoch is not None and now > float(deadline_epoch):
            expired_reasons.append("past_deadline")
        if isinstance(sup_pid, int) and sup_lstart and not verify_pid_identity(sup_pid, sup_lstart, expected_comm=sup_comm):
            expired_reasons.append("supervisor_missing")
        if isinstance(owner_pid, int) and owner_lstart and not verify_pid_identity(owner_pid, owner_lstart, expected_comm=owner_comm):
            expired_reasons.append("owner_missing")
        if state in TERMINAL_STATES and any_live:
            expired_reasons.append(f"live_after_terminal_state:{state}")

        classification = CLASS_EXPIRED_OWNED if expired_reasons else CLASS_ACTIVE_OWNED
        all_live_pids = sorted(set(([pid] if live_root and isinstance(pid, int) else []) + live_attached))
        rss_mb = round(sum(by_pid[p]["rss_mb"] for p in all_live_pids if p in by_pid), 1)
        owned_findings.append({
            "classification": classification,
            "run_id": run_id,
            "pid": pid,
            "live_pids": all_live_pids,
            "agent": rec.get("agent"),
            "project": rec.get("project"),
            "resource_type": rec.get("resource_type"),
            "state": state,
            "started_at": rec.get("started_at"),
            "deadline_at": rec.get("deadline_at"),
            "command_summary": rec.get("command_summary"),
            "rss_mb": rss_mb,
            "signals": expired_reasons if expired_reasons else ["registered", "identity_verified"],
            "suggested_action": (
                f"Review owned run {run_id}; if abandoned, verify PIDs {all_live_pids} before graceful SIGTERM."
                if expired_reasons
                else "No action needed (supervised)."
            ),
        })

    for bad in file_issues:
        stale_entries.append({
            "run_id": None,
            "state": "invalid",
            "reason": f"invalid_registry_entry:{bad['file']}:{bad['error']}",
        })

    return owned_findings, stale_entries, claimed_pids


def collect_audit_report(
    *,
    state_dir: Path | None = None,
    min_age_minutes: int = 30,
) -> dict[str, Any]:
    uid = os.getuid()
    procs = list_user_processes(uid=uid, include_args=True)
    by_pid = {p["pid"]: p for p in procs}
    min_age_sec = max(0, int(min_age_minutes)) * 60

    owned_findings, stale_entries, claimed_pids = _evaluate_registry(state_dir, by_pid)

    active_chrome_versions: set[str] = set()
    orphaned_dev_roots: set[int] = set()
    for p in procs:
        if (
            p.get("is_chrome_bin")
            and p["meta"].get("chrome_type") is None
            and "--headless" not in p["meta"].get("flags", [])
            and p.get("chrome_version")
        ):
            active_chrome_versions.add(p["chrome_version"])

    unregistered_findings: list[dict[str, Any]] = []

    for p in procs:
        pid = p["pid"]
        if pid in claimed_pids:
            continue
        meta = p.get("meta") or {}
        flags = meta.get("flags") or []
        ptype = meta.get("chrome_type")
        udd = meta.get("user_data_dir") or ""
        age_sec = p.get("age_seconds")
        is_old = age_sec is not None and age_sec >= min_age_sec

        if p.get("is_chrome_bin") and ptype is None:
            signals: list[str] = []
            is_headless = "--headless" in flags
            is_auto = "--enable-automation" in flags or "--remote-debugging-pipe" in flags
            is_temp_prof = any(m in udd for m in AUTOMATION_PROFILE_MARKERS)
            if is_headless or is_auto:
                signals.append("headless_or_automation_flags")
            if p["ppid"] == 1:
                signals.append("reparented_ppid_1")
            if is_temp_prof:
                signals.append("temp_automation_profile")
            if is_old:
                signals.append(f"age_ge_{min_age_minutes}m")
            fd_info = None
            if p["ppid"] == 1 and (is_headless or is_auto or is_temp_prof):
                fd_info = get_proc_fd_summary(pid)
                if fd_info["disconnected_stdio_pipes"]:
                    signals.append("disconnected_debug_pipes")
                elif fd_info["listening_ports"] and not fd_info["established_tcp"]:
                    signals.append("listening_debug_port_no_clients")
            ver = p.get("chrome_version")
            if ver and active_chrome_versions and ver not in active_chrome_versions:
                signals.append("superseded_chrome_version")

            if len(signals) >= 3 and (is_headless or is_auto or is_temp_prof):
                cwd = get_proc_cwd(pid)
                unregistered_findings.append({
                    "classification": CLASS_POTENTIALLY_ORPHANED,
                    "resource_type": "browser:automation-root",
                    "pid": pid,
                    "ppid": p["ppid"],
                    "age": _format_age(age_sec),
                    "age_seconds": age_sec,
                    "rss_mb": p["rss_mb"],
                    "cwd": cwd,
                    "profile_hint": udd or None,
                    "chrome_version": ver,
                    "listening_ports": fd_info["listening_ports"] if fd_info else [],
                    "signals": signals,
                    "suggested_action": f"Verify manually (lsof/ps), then consider: kill -TERM {pid}",
                })
            else:
                unregistered_findings.append({
                    "classification": CLASS_UNCLASSIFIED,
                    "resource_type": "browser:chrome-root",
                    "pid": pid,
                    "ppid": p["ppid"],
                    "age": _format_age(age_sec),
                    "age_seconds": age_sec,
                    "rss_mb": p["rss_mb"],
                    "chrome_version": ver,
                    "signals": signals or ["interactive_or_insufficient_orphan_signals"],
                    "suggested_action": "No automatic action; appears interactive or active.",
                })
            continue

        if p.get("is_crashpad"):
            signals = []
            ver = p.get("chrome_version")
            if p["ppid"] == 1:
                signals.append("reparented_ppid_1")
            if ver and active_chrome_versions and ver not in active_chrome_versions:
                signals.append("superseded_chrome_version")
            if is_old:
                signals.append(f"age_ge_{min_age_minutes}m")
            if len(signals) >= 3:
                unregistered_findings.append({
                    "classification": CLASS_POTENTIALLY_ORPHANED,
                    "resource_type": "browser:crashpad-handler",
                    "pid": pid,
                    "ppid": p["ppid"],
                    "age": _format_age(age_sec),
                    "age_seconds": age_sec,
                    "rss_mb": p["rss_mb"],
                    "chrome_version": ver,
                    "signals": signals,
                    "suggested_action": f"Verify manually, then consider: kill -TERM {pid}",
                })
            continue

        if p.get("is_dev_runtime"):
            signals = []
            cwd = get_proc_cwd(pid) or ""
            in_worktree = "/.codex/worktrees/" in cwd or p.get("is_codex_worktree")
            is_orphan_parent = p["ppid"] == 1 or p["ppid"] in orphaned_dev_roots
            fd_info = get_proc_fd_summary(pid)
            if p["ppid"] == 1:
                signals.append("reparented_ppid_1")
            elif p["ppid"] in orphaned_dev_roots:
                signals.append("child_of_orphaned_dev_root")
            if in_worktree:
                signals.append("codex_worktree_path")
            if is_old:
                signals.append(f"age_ge_{min_age_minutes}m")
            if fd_info["listening_ports"] and not fd_info["established_tcp"]:
                signals.append("listening_port_no_clients")
            elif not fd_info["established_tcp"] and is_orphan_parent:
                signals.append("no_established_tcp_clients")

            if is_orphan_parent and len(signals) >= 3:
                orphaned_dev_roots.add(pid)
                unregistered_findings.append({
                    "classification": CLASS_POTENTIALLY_ORPHANED,
                    "resource_type": "dev-server:or-worker",
                    "pid": pid,
                    "ppid": p["ppid"],
                    "age": _format_age(age_sec),
                    "age_seconds": age_sec,
                    "rss_mb": p["rss_mb"],
                    "cwd": cwd or None,
                    "listening_ports": fd_info["listening_ports"],
                    "signals": signals,
                    "suggested_action": f"Verify no worktree task needs it, then consider: kill -TERM {pid}",
                })
            else:
                unregistered_findings.append({
                    "classification": CLASS_UNCLASSIFIED,
                    "resource_type": "dev-server:or-worker",
                    "pid": pid,
                    "ppid": p["ppid"],
                    "age": _format_age(age_sec),
                    "age_seconds": age_sec,
                    "rss_mb": p["rss_mb"],
                    "cwd": cwd or None,
                    "listening_ports": fd_info["listening_ports"],
                    "signals": signals or ["insufficient_orphan_signals"],
                    "suggested_action": "Review manually if unexpected.",
                })
            continue

        if p.get("is_agent_daemon"):
            unregistered_findings.append({
                "classification": CLASS_UNCLASSIFIED,
                "resource_type": "agent-process",
                "pid": pid,
                "ppid": p["ppid"],
                "age": _format_age(age_sec),
                "age_seconds": age_sec,
                "rss_mb": p["rss_mb"],
                "comm": p.get("comm_base") or "",
                "signals": ["unregistered_agent_process"],
                "suggested_action": "Informational only; active/idle agent sessions are never auto-flagged.",
            })

    all_findings = owned_findings + unregistered_findings
    counts = Counter(f["classification"] for f in all_findings)
    grouped = {
        CLASS_ACTIVE_OWNED: [f for f in all_findings if f["classification"] == CLASS_ACTIVE_OWNED],
        CLASS_EXPIRED_OWNED: [f for f in all_findings if f["classification"] == CLASS_EXPIRED_OWNED],
        CLASS_POTENTIALLY_ORPHANED: [f for f in all_findings if f["classification"] == CLASS_POTENTIALLY_ORPHANED],
        CLASS_UNCLASSIFIED: [f for f in all_findings if f["classification"] == CLASS_UNCLASSIFIED],
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "read_only": True,
        "system": {
            "total_user_processes": len(procs),
            "memory": get_memory_snapshot(),
        },
        "summary": {
            "active_and_owned": counts.get(CLASS_ACTIVE_OWNED, 0),
            "expired_and_owned": counts.get(CLASS_EXPIRED_OWNED, 0),
            "potentially_orphaned": counts.get(CLASS_POTENTIALLY_ORPHANED, 0),
            "unclassified": counts.get(CLASS_UNCLASSIFIED, 0),
            "stale_registry_entries": len(stale_entries),
        },
        "classifications": grouped,
        "findings": all_findings,
        "stale_registry_entries": stale_entries,
    }


def prune_registry(
    *,
    state_dir: Path | None = None,
    older_than_days: float = 7.0,
    include_corrupt: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Explicit, non-destructive maintenance: prune old terminal/dead registry JSONs only.

    NEVER signals processes. Refuses to remove any record whose PID or pinned child is still live.
    """
    runs_dir = get_runs_dir(state_dir)
    locks_dir = get_locks_dir(state_dir)
    if not runs_dir.is_dir() or runs_dir.is_symlink():
        return {
            "dry_run": dry_run,
            "older_than_days": older_than_days,
            "pruned_runs": [],
            "pruned_corrupt": [],
            "pruned_locks": [],
            "skipped_live": [],
            "skipped_recent": [],
        }

    cutoff = time.time() - max(0.0, float(older_than_days)) * 86400.0
    procs = list_user_processes(uid=os.getuid(), include_args=False)
    by_pid = {p["pid"]: p for p in procs}
    valid_runs, file_issues = list_runs_readonly(state_dir)

    pruned_runs: list[str] = []
    pruned_corrupt: list[str] = []
    pruned_locks: list[str] = []
    skipped_live: list[str] = []
    skipped_recent: list[str] = []

    for rec in valid_runs:
        rid = rec["run_id"]
        rpath = runs_dir / f"{rid}.json"
        if not rpath.exists() or rpath.is_symlink():
            continue
        # Check if any verified owned process is still alive.
        root_pid = rec.get("pid")
        root_live = bool(
            isinstance(root_pid, int)
            and root_pid in by_pid
            and normalize_lstart(by_pid[root_pid]["start_time"]) == normalize_lstart(rec.get("start_time"))
            and _comm_matches(rec.get("comm"), by_pid[root_pid].get("comm_base"))
            and not by_pid[root_pid]["stat"].startswith("Z")
        )
        child_live = any(
            isinstance(it.get("pid"), int)
            and it["pid"] in by_pid
            and normalize_lstart(by_pid[it["pid"]]["start_time"]) == normalize_lstart(it.get("start_time"))
            and _comm_matches(it.get("comm"), by_pid[it["pid"]].get("comm_base"))
            and not by_pid[it["pid"]]["stat"].startswith("Z")
            for it in (rec.get("owned_pids") or [])
        )
        if root_live or child_live:
            skipped_live.append(rid)
            continue
        if rec.get("state") not in TERMINAL_STATES:
            # Non-terminal record whose PID is gone/reused still respects retention age.
            pass
        try:
            mtime = rpath.lstat().st_mtime
        except OSError:
            continue
        if mtime > cutoff:
            skipped_recent.append(rid)
            continue
        if not dry_run:
            rpath.unlink(missing_ok=True)
            lpath = locks_dir / f"{rid}.lock"
            if lpath.is_file() and not lpath.is_symlink():
                lpath.unlink(missing_ok=True)
                pruned_locks.append(lpath.name)
        pruned_runs.append(rid)

    if include_corrupt:
        for bad in file_issues:
            fname = bad.get("file", "")
            if not fname or "/" in fname or not fname.endswith(".json"):
                continue
            fpath = runs_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                if fpath.lstat().st_mtime > cutoff:
                    continue
            except OSError:
                continue
            if not dry_run:
                fpath.unlink(missing_ok=True)
            pruned_corrupt.append(fname)

    return {
        "dry_run": dry_run,
        "older_than_days": older_than_days,
        "pruned_runs": pruned_runs,
        "pruned_corrupt": pruned_corrupt,
        "pruned_locks": pruned_locks,
        "skipped_live": skipped_live,
        "skipped_recent": skipped_recent,
    }


def format_list_text(state_dir: Path | None = None, show_all: bool = False) -> str:
    valid, issues = list_runs_readonly(state_dir)
    if not valid and not issues:
        return "No registered agent-procs runs."
    lines = [f"{'RUN_ID':<46} {'STATE':<15} {'AGENT':<12} {'TYPE':<19} {'PID':>7} {'STARTED':<20}"]
    rows = valid if show_all else [r for r in valid if r.get("state") not in TERMINAL_STATES]
    if not rows and valid:
        lines.append(f"(0 active runs; {len(valid)} terminal run(s) hidden — pass --all to view)")
    for r in rows:
        lines.append(
            f"{str(r.get('run_id',''))[:46]:<46} "
            f"{str(r.get('state','')):<15} "
            f"{str(r.get('agent',''))[:12]:<12} "
            f"{str(r.get('resource_type',''))[:19]:<19} "
            f"{str(r.get('pid') or '-'):>7} "
            f"{str(r.get('started_at') or '-'):<20}"
        )
    if issues:
        lines.append(f"Invalid/unsafe registry entries flagged: {len(issues)} (run `agent-procs verify-registry`)")
    return "\n".join(lines)


def format_status_text(report: dict[str, Any]) -> str:
    mem = report["system"]["memory"]
    s = report["summary"]
    lines = [
        f"agent-procs status ({report['generated_at']}, read-only, schema v{report['schema_version']})",
        f"  Memory pressure : {mem.get('pressure_label')} (level={mem.get('pressure_level')}, headroom={mem.get('memorystatus_level_pct')}%)",
        f"  Swap usage      : {mem.get('swap_used_mb')} MB used / {mem.get('swap_total_mb')} MB total",
        f"  User processes  : {report['system']['total_user_processes']}",
        f"  Active & owned  : {s['active_and_owned']}",
        f"  Expired & owned : {s['expired_and_owned']}",
        f"  Pot. orphaned   : {s['potentially_orphaned']}",
        f"  Unclassified    : {s['unclassified']}",
        f"  Stale registry  : {s['stale_registry_entries']}",
    ]
    return "\n".join(lines)


def format_audit_text(report: dict[str, Any]) -> str:
    lines = [format_status_text(report), ""]
    for label in (
        CLASS_EXPIRED_OWNED,
        CLASS_POTENTIALLY_ORPHANED,
        CLASS_ACTIVE_OWNED,
        CLASS_UNCLASSIFIED,
    ):
        items = report["classifications"][label]
        lines.append(f"=== {label} ({len(items)}) ===")
        if not items:
            lines.append("  (none)")
            continue
        for item in items:
            pid = item.get("pid")
            rtype = item.get("resource_type", "")
            age = item.get("age", "")
            rss = item.get("rss_mb", 0)
            sigs = ", ".join(item.get("signals") or [])
            extra = ""
            if item.get("cwd"):
                extra += f" cwd={item['cwd']}"
            if item.get("run_id"):
                extra += f" run_id={item['run_id']}"
            if item.get("listening_ports"):
                extra += f" ports={item['listening_ports']}"
            lines.append(f"  PID={pid} type={rtype} age={age} rss={rss}M{extra}")
            lines.append(f"    signals: {sigs}")
            if label in (CLASS_EXPIRED_OWNED, CLASS_POTENTIALLY_ORPHANED):
                lines.append(f"    action : {item.get('suggested_action')}")
    if report["stale_registry_entries"]:
        lines.append(f"\n=== Stale registry entries ({len(report['stale_registry_entries'])}) ===")
        for se in report["stale_registry_entries"][:20]:
            lines.append(f"  run_id={se.get('run_id')} state={se.get('state')} reason={se.get('reason')} pid={se.get('pid')}")
    lines.append("\nNote: audit is strictly read-only. No processes were signaled or terminated.")
    return "\n".join(lines)
