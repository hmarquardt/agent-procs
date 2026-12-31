"""Atomic, locked, symlink-safe, restrictive-permission run-scoped resource registry."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import secrets
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 2
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "agent-procs"
RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
LSTART_RE = re.compile(r"^[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}$")

VALID_STATES = frozenset({
    "starting",
    "running",
    "stopping",
    "completed",
    "timed_out",
    "interrupted",
    "failed",
    "orphan_cleaned",
    "stale",
})

TERMINAL_STATES = frozenset({
    "completed",
    "timed_out",
    "interrupted",
    "failed",
    "orphan_cleaned",
    "stale",
})


class RegistrySecurityError(RuntimeError):
    """Raised when a registry directory or file fails safety checks."""


def utc_now_iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_state_dir() -> Path:
    env = os.environ.get("AGENT_PROCS_STATE_DIR")
    return Path(env).expanduser() if env else DEFAULT_STATE_DIR


def get_runs_dir(state_dir: Path | None = None) -> Path:
    return (state_dir or get_state_dir()) / "runs"


def get_locks_dir(state_dir: Path | None = None) -> Path:
    return (state_dir or get_state_dir()) / "locks"


def _check_safe_dir(path: Path, *, create: bool = False) -> None:
    """Verify directory is not a symlink, is owned by current UID, and has mode 0700."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            return
        # Ensure parent exists without following final symlink.
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise RegistrySecurityError(f"Refusing symlink registry directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise RegistrySecurityError(f"Registry path is not a directory: {path}")
    if st.st_uid != os.getuid():
        raise RegistrySecurityError(f"Registry directory owned by wrong UID: {path}")
    if create and (st.st_mode & 0o077) != 0:
        os.chmod(path, 0o700)


def ensure_state_dirs(state_dir: Path | None = None) -> tuple[Path, Path, Path]:
    base = state_dir or get_state_dir()
    runs = get_runs_dir(base)
    locks = get_locks_dir(base)
    _check_safe_dir(base, create=True)
    _check_safe_dir(runs, create=True)
    _check_safe_dir(locks, create=True)
    return base, runs, locks


def generate_run_id(prefix: str = "run") -> str:
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "-", prefix)[:20].strip("-") or "run"
    ts = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # 128 bits of CSPRNG entropy so run markers cannot be feasibly collided/guessed.
    rand = secrets.token_hex(16)
    return f"{safe_prefix}-{ts}-{os.getpid()}-{rand}"


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return run_id


def run_file_path(run_id: str, state_dir: Path | None = None) -> Path:
    validate_run_id(run_id)
    return get_runs_dir(state_dir) / f"{run_id}.json"


def lock_file_path(run_id: str, state_dir: Path | None = None) -> Path:
    validate_run_id(run_id)
    return get_locks_dir(state_dir) / f"{run_id}.lock"


def _is_valid_pid(val: Any) -> bool:
    return val is None or (isinstance(val, int) and not isinstance(val, bool) and val > 1)


def validate_run_record(data: Any, *, expected_run_id: str | None = None) -> tuple[bool, list[str]]:
    """Validate structure and bounds of a registry record. Malformed records fail closed."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return False, ["record_not_object"]
    sv = data.get("schema_version")
    if sv not in (1, 2):
        errors.append(f"unsupported_schema_version:{sv!r}")
    rid = data.get("run_id")
    if not isinstance(rid, str) or not RUN_ID_RE.match(rid):
        errors.append("invalid_run_id")
    elif expected_run_id is not None and rid != expected_run_id:
        errors.append("run_id_mismatch")
    if data.get("state") not in VALID_STATES:
        errors.append(f"invalid_state:{data.get('state')!r}")
    for pid_key in ("pid", "pgid", "owner_pid", "supervisor_pid"):
        if not _is_valid_pid(data.get(pid_key)):
            errors.append(f"invalid_{pid_key}")
    for ts_key in ("start_time", "owner_start_time", "supervisor_start_time"):
        tv = data.get(ts_key)
        if tv is not None and (not isinstance(tv, str) or not LSTART_RE.match(" ".join(tv.strip().split()))):
            errors.append(f"invalid_{ts_key}")
    if "isolated_pgid" in data and not isinstance(data.get("isolated_pgid"), bool):
        errors.append("invalid_isolated_pgid")
    owned = data.get("owned_pids")
    if owned is not None:
        if not isinstance(owned, list):
            errors.append("invalid_owned_pids")
        else:
            for idx, item in enumerate(owned):
                if not isinstance(item, dict) or not _is_valid_pid(item.get("pid")) or item.get("pid") is None:
                    errors.append(f"invalid_owned_pid_entry:{idx}")
                    break
                st = item.get("start_time")
                if st is not None and (not isinstance(st, str) or not LSTART_RE.match(" ".join(st.strip().split()))):
                    errors.append(f"invalid_owned_pid_start_time:{idx}")
                    break
    tpaths = data.get("temp_paths")
    if tpaths is not None and (not isinstance(tpaths, list) or not all(isinstance(x, str) for x in tpaths)):
        errors.append("invalid_temp_paths")
    ports = data.get("ports")
    if ports is not None and (
        not isinstance(ports, list) or not all(isinstance(x, int) and not isinstance(x, bool) and 0 < x < 65536 for x in ports)
    ):
        errors.append("invalid_ports")
    return len(errors) == 0, errors


def _open_nofollow_read(path: Path) -> tuple[str | None, str | None]:
    """Open regular file without following symlinks; enforce UID and restrictive permissions."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "symlink_refused"
        return None, f"open_error:{type(exc).__name__}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular_file"
        if st.st_uid != os.getuid():
            return None, "wrong_uid"
        if (st.st_mode & 0o077) != 0:
            return None, f"insecure_mode:{oct(st.st_mode & 0o777)}"
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read(), None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


@contextlib.contextmanager
def run_lock(run_id: str, state_dir: Path | None = None) -> Iterator[None]:
    """Acquire an exclusive advisory lock for a single run_id."""
    ensure_state_dirs(state_dir)
    lpath = lock_file_path(run_id, state_dir)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lpath), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise RegistrySecurityError(f"Unsafe lock file: {lpath}")
        if (st.st_mode & 0o077) != 0:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def atomic_write_run(record: dict[str, Any], state_dir: Path | None = None) -> Path:
    """Atomically persist a validated run record with mode 0o600 and fsync."""
    ok, errs = validate_run_record(record)
    if not ok:
        raise ValueError(f"Refusing to persist invalid run record: {errs}")
    ensure_state_dirs(state_dir)
    run_id = validate_run_id(str(record["run_id"]))
    dest = run_file_path(run_id, state_dir)
    payload = json.dumps(record, indent=2, sort_keys=True) + "\n"
    tmp_name = f".{run_id}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    tmp_path = dest.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(dest))
        os.chmod(dest, 0o600)
        try:
            dfd = os.open(str(dest.parent), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return dest


def read_run(run_id: str, state_dir: Path | None = None) -> dict[str, Any] | None:
    """Read and validate a single run record safely; returns None on error/tampering."""
    try:
        path = run_file_path(run_id, state_dir)
        text, err = _open_nofollow_read(path)
        if err or text is None:
            return None
        data = json.loads(text)
        ok, _ = validate_run_record(data, expected_run_id=run_id)
        return data if ok else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def update_run(run_id: str, mutator, state_dir: Path | None = None) -> dict[str, Any] | None:
    """Locked read-modify-write update of a run record."""
    with run_lock(run_id, state_dir):
        rec = read_run(run_id, state_dir)
        if rec is None:
            return None
        mutator(rec)
        rec["updated_at"] = utc_now_iso()
        atomic_write_run(rec, state_dir)
        return rec


def list_runs_readonly(state_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read all run records strictly read-only, rejecting symlinks/wrong-UID/insecure-mode/invalid schema."""
    base = state_dir or get_state_dir()
    runs_dir = get_runs_dir(base)
    try:
        _check_safe_dir(base, create=False)
        _check_safe_dir(runs_dir, create=False)
    except RegistrySecurityError as exc:
        return [], [{"file": str(runs_dir), "error": str(exc)}]
    if not runs_dir.is_dir():
        return [], []
    valid: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    try:
        entries = sorted(runs_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return [], []
    for entry in entries:
        name = entry.name
        if name.startswith(".") or not name.endswith(".json"):
            continue
        expected_rid = name[:-5]
        text, err = _open_nofollow_read(entry)
        if err or text is None:
            issues.append({"file": name, "error": err or "read_failed"})
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            issues.append({"file": name, "error": "invalid_json"})
            continue
        ok, errs = validate_run_record(data, expected_run_id=expected_rid)
        if not ok:
            issues.append({"file": name, "error": ",".join(errs)})
            continue
        valid.append(data)
    return valid, issues


def verify_registry_readonly(state_dir: Path | None = None) -> dict[str, Any]:
    """Read-only integrity check of registry directories, permissions, symlinks, and schemas."""
    base = state_dir or get_state_dir()
    runs_dir = get_runs_dir(base)
    locks_dir = get_locks_dir(base)
    dir_issues: list[dict[str, Any]] = []
    for d in (base, runs_dir, locks_dir):
        if not d.exists() and not d.is_symlink():
            continue
        try:
            st = os.lstat(d)
            if stat.S_ISLNK(st.st_mode):
                dir_issues.append({"path": str(d), "error": "symlink_directory"})
            elif not stat.S_ISDIR(st.st_mode):
                dir_issues.append({"path": str(d), "error": "not_a_directory"})
            elif st.st_uid != os.getuid():
                dir_issues.append({"path": str(d), "error": "wrong_uid"})
            elif (st.st_mode & 0o077) != 0:
                dir_issues.append({"path": str(d), "error": f"insecure_mode:{oct(st.st_mode & 0o777)}"})
        except OSError as exc:
            dir_issues.append({"path": str(d), "error": type(exc).__name__})

    valid, file_issues = list_runs_readonly(state_dir)
    stray_tmp: list[str] = []
    if runs_dir.is_dir() and not runs_dir.is_symlink():
        try:
            for e in runs_dir.iterdir():
                if e.name.startswith(".") and ".tmp." in e.name:
                    stray_tmp.append(e.name)
        except OSError:
            pass

    healthy = not dir_issues and not file_issues
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_at": utc_now_iso(),
        "read_only": True,
        "state_dir_exists": base.exists(),
        "healthy": healthy,
        "valid_runs": len(valid),
        "directory_issues": dir_issues,
        "file_issues": file_issues,
        "stray_tmp_files": stray_tmp,
    }


def make_run_record(
    *,
    run_id: str,
    pid: int | None,
    ppid: int | None,
    pgid: int | None,
    isolated_pgid: bool,
    start_time: str | None,
    comm: str | None = None,
    owner_pid: int | None,
    owner_start_time: str | None,
    owner_comm: str | None = None,
    supervisor_pid: int,
    supervisor_start_time: str | None,
    supervisor_comm: str | None = None,
    project: str,
    agent: str,
    resource_type: str,
    command_summary: str,
    deadline_seconds: float | None,
    grace_seconds: float = 4.0,
    temp_paths: list[str] | None = None,
    ports: list[int] | None = None,
    owned_pids: list[dict[str, Any]] | None = None,
    state: str = "running",
) -> dict[str, Any]:
    now = time.time()
    deadline_epoch = (now + deadline_seconds) if deadline_seconds is not None and deadline_seconds > 0 else None
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": validate_run_id(run_id),
        "state": state,
        "pid": pid,
        "ppid": ppid,
        "pgid": pgid,
        "isolated_pgid": bool(isolated_pgid),
        "start_time": start_time,
        "comm": os.path.basename(comm) if comm else None,
        "started_at": utc_now_iso(now),
        "started_epoch": now,
        "updated_at": utc_now_iso(now),
        "ended_at": None,
        "exit_code": None,
        "owner_pid": owner_pid,
        "owner_start_time": owner_start_time,
        "owner_comm": os.path.basename(owner_comm) if owner_comm else None,
        "supervisor_pid": supervisor_pid,
        "supervisor_start_time": supervisor_start_time,
        "supervisor_comm": os.path.basename(supervisor_comm) if supervisor_comm else None,
        "project": project,
        "agent": agent,
        "resource_type": resource_type,
        "command_summary": command_summary,
        "deadline_at": utc_now_iso(deadline_epoch) if deadline_epoch is not None else None,
        "deadline_epoch": deadline_epoch,
        "grace_seconds": grace_seconds,
        "marker": f"--agent-procs-run-id={run_id}",
        "owned_pids": list(owned_pids or []),
        "temp_paths": list(temp_paths or []),
        "ports": list(ports or []),
        "notes": [],
    }
