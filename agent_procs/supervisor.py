"""Hardened independent supervisor with pre-spawn registration and lineage-corroborated pinning."""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .procinfo import (
    discover_lineage_marked_children,
    get_proc_info,
    redact_path,
    sanitize_command_summary,
    terminate_owned_tree,
    verify_pid_identity,
)
from .registry import (
    atomic_write_run,
    generate_run_id,
    get_state_dir,
    make_run_record,
    update_run,
    utc_now_iso,
)


def _detect_agent(explicit: str | None) -> str:
    if explicit:
        return explicit.strip()[:48]
    for env_key in ("AGENT_PROCS_AGENT", "CLINE_SESSION_ID", "OPENCODE_SESSION_ID", "CODEX_SANDBOX"):
        val = os.environ.get(env_key)
        if not val:
            continue
        if env_key == "AGENT_PROCS_AGENT":
            return val.strip()[:48]
        if env_key == "CLINE_SESSION_ID":
            return "cline"
        if env_key == "OPENCODE_SESSION_ID":
            return "opencode"
        if env_key == "CODEX_SANDBOX":
            return "codex"
    if os.environ.get("ANTIGRAVITY_CLI") or os.environ.get("AGY_SESSION_ID"):
        return "antigravity"
    return "cli"


def _emit_stdout(payload: dict[str, Any]) -> None:
    try:
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()
    except OSError:
        pass


def _finalize_record(
    run_id: str,
    state: str,
    exit_code: int | None,
    cleanup_summary: dict[str, Any] | None = None,
    note: str | None = None,
    state_dir: Path | None = None,
) -> None:
    def _mut(rec: dict[str, Any]) -> None:
        rec["state"] = state
        rec["exit_code"] = exit_code
        rec["ended_at"] = utc_now_iso()
        if cleanup_summary is not None:
            rec["cleanup"] = {
                "found": cleanup_summary.get("found", 0),
                "sigterm_count": len(cleanup_summary.get("sigterm_sent", [])),
                "sigkill_count": len(cleanup_summary.get("sigkill_sent", [])),
                "remaining_count": len(cleanup_summary.get("remaining", [])),
                "cleaned_temp_paths_count": len(cleanup_summary.get("cleaned_temp_paths", [])),
            }
        if note:
            rec.setdefault("notes", []).append(note)

    update_run(run_id, _mut, state_dir=state_dir)


def run_supervised(
    command: list[str],
    *,
    timeout_seconds: float | None = 300.0,
    grace_seconds: float = 4.0,
    agent: str | None = None,
    project: str | None = None,
    resource_type: str = "command",
    run_id: str | None = None,
    temp_paths: list[str] | None = None,
    ports: list[int] | None = None,
    watch_owner: bool = True,
    cwd: str | None = None,
    state_dir: Path | None = None,
) -> int:
    """Spawn and supervise a command in an isolated process group.

    Installs signal handlers and writes a 'starting' registry record BEFORE Popen()
    so signals arriving between launch and registration cannot leave an orphan.
    """
    if not command:
        print("agent-procs run: missing command", file=sys.stderr)
        return 2

    rid = run_id or generate_run_id(resource_type.replace(":", "-"))
    sdir = state_dir or get_state_dir()
    sup_pid = os.getpid()
    sup_info = get_proc_info(sup_pid)
    sup_lstart = sup_info["start_time"] if sup_info else None
    sup_comm = sup_info["comm_base"] if sup_info else None

    owner_pid = os.getppid()
    owner_info = get_proc_info(owner_pid) if owner_pid > 1 else None
    owner_lstart = owner_info["start_time"] if owner_info else None
    owner_comm = owner_info["comm_base"] if owner_info else None

    proj_dir = redact_path(os.path.abspath(project or cwd or os.getcwd()))
    deadline_sec = None if (timeout_seconds is not None and timeout_seconds <= 0) else timeout_seconds

    received_signal: list[int] = []

    def _on_signal(signum: int, _frame: Any) -> None:
        if not received_signal:
            received_signal.append(signum)

    prev_handlers = {}
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            prev_handlers[sig] = signal.signal(sig, _on_signal)
        except (OSError, ValueError):
            pass

    # Write 'starting' record BEFORE spawning child so crash/signal window is covered.
    record = make_run_record(
        run_id=rid,
        pid=None,
        ppid=sup_pid,
        pgid=None,
        isolated_pgid=True,
        start_time=None,
        comm=None,
        owner_pid=owner_pid if owner_pid > 1 else None,
        owner_start_time=owner_lstart,
        owner_comm=owner_comm,
        supervisor_pid=sup_pid,
        supervisor_start_time=sup_lstart,
        supervisor_comm=sup_comm,
        project=proj_dir,
        agent=_detect_agent(agent),
        resource_type=resource_type,
        command_summary=sanitize_command_summary(command),
        deadline_seconds=deadline_sec,
        grace_seconds=grace_seconds,
        temp_paths=temp_paths,
        ports=ports,
        state="starting",
    )
    atomic_write_run(record, state_dir=sdir)

    child_env = os.environ.copy()
    child_env["AGENT_PROCS_RUN_ID"] = rid
    child_env["AGENT_PROCS_STATE_DIR"] = str(sdir)
    child_env["AGENT_PROCS_SUPERVISOR_PID"] = str(sup_pid)
    if deadline_sec is not None:
        child_env["AGENT_PROCS_DEADLINE_EPOCH"] = str(time.time() + deadline_sec)

    proc: subprocess.Popen | None = None
    try:
        try:
            proc = subprocess.Popen(
                command,
                cwd=cwd,
                env=child_env,
                start_new_session=True,
            )
        except OSError as exc:
            _finalize_record(rid, "failed", 127, note=f"spawn_error:{type(exc).__name__}", state_dir=sdir)
            print(f"agent-procs run: failed to execute command: {exc}", file=sys.stderr)
            return 127

        child_pid = proc.pid
        child_info = get_proc_info(child_pid)
        child_lstart = child_info["start_time"] if child_info else None
        child_comm = child_info["comm_base"] if child_info else None
        try:
            child_pgid = os.getpgid(child_pid)
        except OSError:
            child_pgid = child_pid

        record["pid"] = child_pid
        record["pgid"] = child_pgid
        record["start_time"] = child_lstart
        record["comm"] = child_comm
        record["state"] = "running"
        atomic_write_run(record, state_dir=sdir)

        deadline_mono = (time.monotonic() + deadline_sec) if deadline_sec is not None else None
        last_owner_check = time.monotonic()
        last_pin_scan = time.monotonic()
        outcome_state = "completed"
        outcome_code = 0
        note: str | None = None

        while True:
            rc = proc.poll()
            if rc is not None:
                outcome_code = rc
                outcome_state = "completed" if rc == 0 else "failed"
                break

            if received_signal:
                sig_num = received_signal[0]
                outcome_state = "interrupted"
                outcome_code = 128 + sig_num
                note = f"received_signal_{sig_num}"
                break

            now_mono = time.monotonic()
            if deadline_mono is not None and now_mono >= deadline_mono:
                outcome_state = "timed_out"
                outcome_code = 124
                note = f"deadline_exceeded_{deadline_sec}s"
                break

            if watch_owner and owner_pid > 1 and owner_lstart and (now_mono - last_owner_check) >= 0.4:
                last_owner_check = now_mono
                if not verify_pid_identity(owner_pid, owner_lstart, expected_comm=owner_comm):
                    outcome_state = "orphan_cleaned"
                    outcome_code = 125
                    note = "owner_process_disappeared"
                    break

            # Periodically pin live descendants so even detached grandchildren remain tracked.
            if child_lstart and (now_mono - last_pin_scan) >= 0.5:
                last_pin_scan = now_mono
                marked = discover_lineage_marked_children(
                    owner_pid=child_pid,
                    owner_start_time=child_lstart,
                    owner_comm=child_comm,
                    run_id=rid,
                    started_epoch=float(record["started_epoch"]),
                )
                added = False
                for entry in marked:
                    if not any(x["pid"] == entry["pid"] and x["start_time"] == entry["start_time"] for x in record["owned_pids"]):
                        record["owned_pids"].append(entry)
                        added = True
                if added:
                    update_run(rid, lambda r: r.__setitem__("owned_pids", list(record["owned_pids"])), state_dir=sdir)

            time.sleep(0.1)

        update_run(rid, lambda r: r.__setitem__("state", "stopping"), state_dir=sdir)
        cleanup = terminate_owned_tree(record, grace_seconds=grace_seconds, live_supervisor_pgid_sweep=True)
        try:
            proc.poll()
        except OSError:
            pass
        _finalize_record(rid, outcome_state, outcome_code, cleanup_summary=cleanup, note=note, state_dir=sdir)
        return outcome_code
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass


def run_attached_supervisor(
    *,
    run_id: str,
    owner_pid: int,
    owner_lstart: str | None,
    resource_type: str,
    project: str,
    agent: str | None = None,
    timeout_seconds: float | None = 300.0,
    grace_seconds: float = 4.0,
    command_summary: str = "attached-browser",
    state_dir: Path | None = None,
) -> int:
    """Independent supervisor attached to a Node/Playwright/Puppeteer owner.

    Protocol:
      - Writes 'starting' -> 'running' record FIRST, then emits `{"event":"ready"}` on stdout.
      - While `owner_pid` is verified alive, pins corroborated descendants via `attach_pid`
        and `discover_children` (plus periodic 250ms lineage scans).
      - Once `owner_pid` disappears (e.g. SIGKILL), NEVER adopts new PPID=1/marker-only
        processes; fails closed and tears down ONLY pinned verified owned PIDs + descendants.
    """
    sdir = state_dir or get_state_dir()
    sup_pid = os.getpid()
    sup_info = get_proc_info(sup_pid)
    sup_lstart = sup_info["start_time"] if sup_info else None
    sup_comm = sup_info["comm_base"] if sup_info else None

    oinfo = get_proc_info(owner_pid)
    if not owner_lstart:
        owner_lstart = oinfo["start_time"] if oinfo else None
    owner_comm = oinfo["comm_base"] if oinfo else None

    deadline_sec = None if (timeout_seconds is not None and timeout_seconds <= 0) else timeout_seconds

    record = make_run_record(
        run_id=run_id,
        pid=owner_pid,
        ppid=None,
        pgid=None,
        isolated_pgid=False,
        start_time=owner_lstart,
        comm=owner_comm,
        owner_pid=owner_pid,
        owner_start_time=owner_lstart,
        owner_comm=owner_comm,
        supervisor_pid=sup_pid,
        supervisor_start_time=sup_lstart,
        supervisor_comm=sup_comm,
        project=redact_path(os.path.abspath(project or os.getcwd())),
        agent=_detect_agent(agent),
        resource_type=resource_type,
        command_summary=command_summary[:220],
        deadline_seconds=deadline_sec,
        grace_seconds=grace_seconds,
        state="running",
    )
    atomic_write_run(record, state_dir=sdir)
    _emit_stdout({"event": "ready", "run_id": run_id, "supervisor_pid": sup_pid})

    received_signal: list[int] = []

    def _on_signal(signum: int, _frame: Any) -> None:
        if not received_signal:
            received_signal.append(signum)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, _on_signal)
        except (OSError, ValueError):
            pass

    stdin_fd = sys.stdin.fileno()
    buf = b""
    completed_cleanly = False
    completion_exit = 0
    stdin_closed = False
    deadline_mono = (time.monotonic() + deadline_sec) if deadline_sec is not None else None
    last_owner_check = time.monotonic()
    last_lineage_scan = time.monotonic()

    def _persist() -> None:
        update_run(
            run_id,
            lambda r: (
                r.__setitem__("owned_pids", list(record["owned_pids"])),
                r.__setitem__("temp_paths", list(record["temp_paths"])),
                r.__setitem__("ports", list(record["ports"])),
                r.__setitem__("deadline_at", record["deadline_at"]),
                r.__setitem__("deadline_epoch", record["deadline_epoch"]),
            ),
            state_dir=sdir,
        )

    def _pin_entry(entry: dict[str, Any]) -> bool:
        if any(x["pid"] == entry["pid"] and x["start_time"] == entry["start_time"] for x in record["owned_pids"]):
            return False
        record["owned_pids"].append(entry)
        return True

    def _scan_lineage() -> int:
        if not owner_lstart:
            return 0
        found = discover_lineage_marked_children(
            owner_pid=owner_pid,
            owner_start_time=owner_lstart,
            owner_comm=owner_comm,
            run_id=run_id,
            started_epoch=float(record["started_epoch"]),
        )
        added = 0
        for entry in found:
            if _pin_entry(entry):
                added += 1
        if added:
            _persist()
        return len(record["owned_pids"])

    def _handle_message(raw_line: str) -> None:
        nonlocal completed_cleanly, completion_exit, deadline_mono
        raw_line = raw_line.strip()
        if not raw_line:
            return
        try:
            msg = json.loads(raw_line)
        except ValueError:
            return
        op = msg.get("op")
        if op == "attach_pid":
            apid = msg.get("pid")
            if isinstance(apid, int) and apid > 1 and apid != owner_pid:
                pinfo = get_proc_info(apid)
                if pinfo and not pinfo["stat"].startswith("Z") and pinfo["uid"] == os.getuid():
                    # Verify process started around or after run start (rejects arbitrary ancient PIDs).
                    pst = pinfo.get("start_time_epoch")
                    if pst is None or pst >= float(record["started_epoch"]) - 5.0:
                        entry = {
                            "pid": apid,
                            "start_time": pinfo["start_time"],
                            "role": str(msg.get("role") or "browser")[:32],
                            "comm": pinfo["comm_base"],
                            "pgid": pinfo["pgid"],
                        }
                        if _pin_entry(entry):
                            _persist()
                        _emit_stdout({"event": "attached", "pid": apid, "ok": True})
                    else:
                        _emit_stdout({"event": "attached", "pid": apid, "ok": False, "reason": "predates_run"})
        elif op == "discover_children":
            count = _scan_lineage()
            _emit_stdout({"event": "discovered", "pinned_count": count})
        elif op == "add_temp_path":
            tpath = msg.get("path")
            if isinstance(tpath, str) and tpath and tpath not in record["temp_paths"]:
                record["temp_paths"].append(tpath)
                _persist()
        elif op == "add_port":
            port = msg.get("port")
            if isinstance(port, int) and 0 < port < 65536 and port not in record["ports"]:
                record["ports"].append(port)
                _persist()
        elif op == "set_deadline":
            secs = msg.get("timeout_seconds")
            if isinstance(secs, (int, float)) and secs > 0:
                deadline_mono = time.monotonic() + float(secs)
                epoch = time.time() + float(secs)
                record["deadline_epoch"] = epoch
                record["deadline_at"] = utc_now_iso(epoch)
                _persist()
        elif op == "complete":
            completed_cleanly = True
            completion_exit = int(msg.get("exit_code") or 0)

    outcome_state = "completed"
    note: str | None = None

    while True:
        if completed_cleanly:
            outcome_state = "completed" if completion_exit == 0 else "failed"
            break
        if received_signal:
            outcome_state = "interrupted"
            completion_exit = 128 + received_signal[0]
            note = f"supervisor_signal_{received_signal[0]}"
            break
        now_mono = time.monotonic()
        if deadline_mono is not None and now_mono >= deadline_mono:
            outcome_state = "timed_out"
            completion_exit = 124
            note = "deadline_exceeded"
            break
        if stdin_closed:
            outcome_state = "orphan_cleaned"
            completion_exit = 125
            note = "owner_stdin_eof"
            break
        if owner_pid > 1 and owner_lstart and (now_mono - last_owner_check) >= 0.35:
            last_owner_check = now_mono
            if not verify_pid_identity(owner_pid, owner_lstart, expected_comm=owner_comm):
                outcome_state = "orphan_cleaned"
                completion_exit = 125
                note = "owner_process_disappeared"
                break
        if owner_pid > 1 and owner_lstart and (now_mono - last_lineage_scan) >= 0.3:
            last_lineage_scan = now_mono
            _scan_lineage()

        try:
            readable, _, _ = select.select([stdin_fd], [], [], 0.15)
        except (OSError, ValueError):
            stdin_closed = True
            continue

        if readable:
            try:
                chunk = os.read(stdin_fd, 4096)
            except OSError:
                stdin_closed = True
                continue
            if not chunk:
                stdin_closed = True
                continue
            buf += chunk
            while b"\n" in buf:
                line_bytes, buf = buf.split(b"\n", 1)
                _handle_message(line_bytes.decode("utf-8", errors="replace"))
                if completed_cleanly:
                    break

    if outcome_state == "orphan_cleaned":
        time.sleep(0.2)

    # NEVER signal the Node owner_pid itself in attached mode — only pinned verified children & descendants.
    teardown_record = dict(record)
    teardown_record["pid"] = None
    teardown_record["start_time"] = None
    teardown_record["comm"] = None
    teardown_record["isolated_pgid"] = False

    update_run(run_id, lambda r: r.__setitem__("state", "stopping"), state_dir=sdir)
    cleanup = terminate_owned_tree(teardown_record, grace_seconds=grace_seconds)
    _finalize_record(run_id, outcome_state, completion_exit, cleanup_summary=cleanup, note=note, state_dir=sdir)
    _emit_stdout({
        "event": "completed",
        "run_id": run_id,
        "state": outcome_state,
        "remaining_count": len(cleanup.get("remaining", [])),
        "cleaned_temp_paths_count": len(cleanup.get("cleaned_temp_paths", [])),
    })
    return 0
