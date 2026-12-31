"""Hardened macOS/POSIX process inspection, UTC PID identity, fail-closed ownership, and safe cleanup."""

from __future__ import annotations

import os
import re
import shutil
import signal as _signal
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Explicit UTC / C locale env for all ps invocations so lstart is timezone- and locale-invariant.
def _ps_env() -> dict[str, str]:
    env = os.environ.copy()
    env["TZ"] = "UTC"
    env["LC_ALL"] = "C"
    return env


SAFE_FLAG_PREFIXES = (
    "--headless",
    "--enable-automation",
    "--type=",
    "--utility-sub-type=",
    "--extension-process",
    "--agent-procs-run-id=",
    "--remote-debugging-pipe",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--use-angle=",
    "--local",
)

SECRET_KV_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|auth|bearer|cookie|credential|session|private[_-]?key)"
)
TOKEN_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.)"
)
URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@")
USER_HOME_RE = re.compile(r"/Users/[^/\s\"']+|/home/[^/\s\"']+")
LSTART_FORMAT = "%a %b %d %H:%M:%S %Y"


def redact_path(path: str) -> str:
    if not path:
        return ""
    path = URL_CREDS_RE.sub(r"\1<REDACTED>@", path)
    return USER_HOME_RE.sub(lambda m: "/Users/<user>" if m.group(0).startswith("/Users/") else "/home/<user>", path)


def normalize_lstart(value: str | None) -> str | None:
    if not value:
        return None
    norm = " ".join(value.strip().split())
    return norm or None


def parse_lstart_utc_epoch(value: str | None) -> float | None:
    norm = normalize_lstart(value)
    if not norm:
        return None
    try:
        dt = datetime.strptime(norm, LSTART_FORMAT).replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def parse_etime_seconds(etime: str | None) -> int | None:
    if not etime:
        return None
    s = etime.strip()
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        if not d_part.isdigit():
            return None
        days = int(d_part)
    parts = s.split(":")
    if not all(p.isdigit() for p in parts):
        return None
    nums = [int(p) for p in parts]
    if len(nums) == 3:
        h, m, sec = nums
    elif len(nums) == 2:
        h, m, sec = 0, nums[0], nums[1]
    elif len(nums) == 1:
        h, m, sec = 0, 0, nums[0]
    else:
        return None
    return days * 86400 + h * 3600 + m * 60 + sec


def _safe_comm_base(raw_comm: str | None) -> str:
    if not raw_comm:
        return ""
    return os.path.basename(raw_comm.strip().split()[0]) if raw_comm.strip() else ""


def sanitize_command_summary(argv: list[str] | str) -> str:
    """Allowlist-only command summary: executable basename + safe structural flags.

    Never records credentials, URL userinfo/query strings, tokens, env vars, or arbitrary positional args.
    """
    tokens = argv.strip().split() if isinstance(argv, str) else list(argv)
    if not tokens:
        return ""
    exe = os.path.basename(URL_CREDS_RE.sub("", tokens[0])) or "command"
    if SECRET_KV_RE.search(exe) or TOKEN_RE.search(exe):
        exe = "<REDACTED>"
    safe_parts = [exe]
    i = 1
    while i < len(tokens) and len(safe_parts) < 12:
        tok = tokens[i]
        if URL_CREDS_RE.search(tok) or SECRET_KV_RE.search(tok) or TOKEN_RE.search(tok):
            safe_parts.append("<REDACTED>")
            i += 1
            continue
        if tok == "--port" and i + 1 < len(tokens) and tokens[i + 1].isdigit():
            safe_parts.append(f"--port {tokens[i + 1]}")
            i += 2
            continue
        if tok.startswith("--port=") and tok[7:].isdigit():
            safe_parts.append(tok)
            i += 1
            continue
        if tok == "--remote-debugging-port" or tok.startswith("--remote-debugging-port="):
            safe_parts.append(tok.split("?", 1)[0][:40])
            i += 1
            continue
        if any(tok == p or tok.startswith(p) for p in SAFE_FLAG_PREFIXES):
            safe_parts.append(redact_path(tok.split("?", 1)[0])[:96])
        i += 1
    return " ".join(safe_parts)[:220]


def extract_safe_metadata(args: str) -> dict[str, Any]:
    flags: list[str] = []
    ptype = None
    udd = None
    marker = None
    ports: list[int] = []

    m_type = re.search(r"--type=([A-Za-z0-9_-]+)", args)
    if m_type:
        ptype = m_type.group(1)
        flags.append(f"--type={ptype}")
    if "--extension-process" in args:
        flags.append("--extension-process")
    if "--headless" in args:
        flags.append("--headless")
    if "--enable-automation" in args:
        flags.append("--enable-automation")
    if "--remote-debugging-pipe" in args:
        flags.append("--remote-debugging-pipe")
    m_rdp = re.search(r"--remote-debugging-port=(\d+)", args)
    if m_rdp:
        flags.append("--remote-debugging-port")
        try:
            val = int(m_rdp.group(1))
            if 0 < val < 65536:
                ports.append(val)
        except ValueError:
            pass
    m_udd = re.search(r'--user-data-dir=(?:"([^"]+)"|([^\s]+))', args)
    if m_udd:
        udd = redact_path(m_udd.group(1) or m_udd.group(2))
    m_marker = re.search(r"--agent-procs-run-id=([A-Za-z0-9._-]+)", args)
    if m_marker:
        marker = m_marker.group(1)
    for m_p in re.finditer(r"(?:--port[= ](\d+)|entry=127\.0\.0\.1:(\d+))", args):
        raw_p = m_p.group(1) or m_p.group(2)
        if raw_p and raw_p.isdigit():
            val = int(raw_p)
            if 0 < val < 65536 and val not in ports:
                ports.append(val)
    return {
        "flags": flags,
        "chrome_type": ptype,
        "user_data_dir": udd,
        "run_marker": marker,
        "ports": ports,
    }


def _parse_ps_line(line: str) -> dict[str, Any] | None:
    m = re.match(
        r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+([0-9.]+)\s+(\d+)\s+(\S+)\s+"
        r"([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)$",
        line,
    )
    if not m:
        return None
    pid, ppid, pgid, uid, stat_s, pcpu, rss_kb, etime, lstart, rest = m.groups()
    return {
        "pid": int(pid),
        "ppid": int(ppid),
        "pgid": int(pgid),
        "uid": int(uid),
        "stat": stat_s,
        "pcpu": float(pcpu),
        "rss_mb": round(int(rss_kb) / 1024.0, 2),
        "etime": etime,
        "age_seconds": parse_etime_seconds(etime),
        "start_time": normalize_lstart(lstart),
        "start_time_epoch": parse_lstart_utc_epoch(lstart),
        "rest": rest,
    }


def get_proc_info(pid: int) -> dict[str, Any] | None:
    """Inspect a single PID using UTC/C lstart and full comm= as the final column."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    try:
        out = subprocess.check_output(
            ["ps", "-ww", "-p", str(pid), "-o", "pid=,ppid=,pgid=,uid=,stat=,pcpu=,rss=,etime=,lstart=,comm="],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
            env=_ps_env(),
        )
    except (subprocess.CalledProcessError, OSError):
        return None
    for line in out.splitlines():
        parsed = _parse_ps_line(line)
        if parsed and parsed["pid"] == pid:
            comm = parsed.pop("rest").strip()
            parsed["comm"] = comm
            parsed["comm_base"] = os.path.basename(comm) if comm else ""
            return parsed
    return None


def verify_pid_identity(
    pid: int | None,
    expected_lstart: str | None,
    expected_comm: str | None = None,
    expected_uid: int | None = None,
) -> bool:
    """Strict PID-reuse-safe identity verification: (uid, pid, non-zombie, UTC lstart, comm basename)."""
    if not isinstance(pid, int) or pid <= 1 or not expected_lstart:
        return False
    info = get_proc_info(pid)
    if info is None or info["stat"].startswith("Z"):
        return False
    uid_check = os.getuid() if expected_uid is None else expected_uid
    if info["uid"] != uid_check:
        return False
    if normalize_lstart(info["start_time"]) != normalize_lstart(expected_lstart):
        return False
    if expected_comm:
        exp_base = os.path.basename(expected_comm)
        live_base = info.get("comm_base") or ""
        # macOS comm= can rarely differ on truncated names; accept exact match or prefix match when live >= 15 chars.
        if exp_base and live_base and exp_base != live_base:
            if not (len(live_base) >= 15 and exp_base.startswith(live_base)) and not (
                len(exp_base) >= 15 and live_base.startswith(exp_base)
            ):
                return False
    return True


def _comm_matches(expected_comm: str | None, live_comm: str | None) -> bool:
    if not expected_comm:
        return True
    exp = os.path.basename(expected_comm)
    live = os.path.basename(live_comm or "")
    if not exp or not live:
        return True
    if exp == live:
        return True
    if len(live) >= 15 and exp.startswith(live):
        return True
    if len(exp) >= 15 and live.startswith(exp):
        return True
    return False


def list_user_processes(uid: int | None = None, include_args: bool = True) -> list[dict[str, Any]]:
    """List processes for a UID using UTC/C ps. Never reads environment variables."""
    target_uid = os.getuid() if uid is None else uid
    cols = "pid=,ppid=,pgid=,uid=,stat=,pcpu=,rss=,etime=,lstart=,comm="
    if include_args:
        # Run a second lightweight call for comm= only if we need untruncated exe basename?
        # Here we get args= which starts with full executable path on macOS.
        cols = "pid=,ppid=,pgid=,uid=,stat=,pcpu=,rss=,etime=,lstart=,args="
    try:
        out = subprocess.check_output(
            ["ps", "-ww", "-u", str(target_uid), "-o", cols],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
            env=_ps_env(),
        )
    except (subprocess.CalledProcessError, OSError):
        return []
    result: list[dict[str, Any]] = []
    for line in out.splitlines():
        parsed = _parse_ps_line(line)
        if not parsed:
            continue
        rest = parsed.pop("rest")
        if include_args:
            meta = extract_safe_metadata(rest)
            parsed["meta"] = meta
            # Preserve spaces in macOS executable paths (e.g. ".../Contents/MacOS/Google Chrome --flag").
            exe_token = rest.split(" --", 1)[0].split(" -", 1)[0].strip() if rest else ""
            if not exe_token:
                parts = rest.split()
                exe_token = parts[0] if parts else ""
            parsed["comm_hint"] = redact_path(exe_token)
            parsed["comm_base"] = os.path.basename(exe_token) if exe_token else ""
            m_ver = re.search(r"Google Chrome Framework\.framework/Versions/([0-9.]+)/", rest)
            parsed["chrome_version"] = m_ver.group(1) if m_ver else None
            low = rest.lower()
            parsed["is_chrome_bin"] = (
                "/google chrome.app/contents/macos/google chrome" in low
                or "/chromium" in low
                or "chrome-headless-shell" in low
            )
            parsed["is_crashpad"] = "chrome_crashpad_handler" in low
            parsed["is_dev_runtime"] = bool(
                re.search(
                    r"\b(wrangler|workerd|esbuild|astro(?:\.mjs)?|vite|next-server|webpack)\b",
                    low,
                )
                and "google chrome" not in low
            )
            parsed["is_codex_worktree"] = "/.codex/worktrees/" in rest
            parsed["is_agent_daemon"] = bool(
                re.search(r"\b(opencode|cline|codex|agy)\b", low) and "agent-procs" not in low
            )
        else:
            raw_comm = rest.strip()
            parsed["comm_hint"] = redact_path(raw_comm)
            parsed["comm_base"] = os.path.basename(raw_comm) if raw_comm else ""
            parsed["meta"] = {}
        result.append(parsed)
    return result


def get_proc_cwd(pid: int) -> str | None:
    try:
        out = subprocess.check_output(
            ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, OSError):
        return None
    for line in out.splitlines():
        if line.startswith("n"):
            return redact_path(line[1:].strip())
    return None


def get_proc_fd_summary(pid: int) -> dict[str, Any]:
    res: dict[str, Any] = {
        "disconnected_stdio_pipes": False,
        "listening_ports": [],
        "established_tcp": [],
    }
    try:
        fd_out = subprocess.check_output(
            ["lsof", "-a", "-p", str(pid), "-d", "1,2,3,4", "-n", "-P"],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
        )
        pipe_lines = [ln for ln in fd_out.splitlines()[1:] if "unix" in ln or "PIPE" in ln]
        if pipe_lines and all("->(none)" in ln for ln in pipe_lines):
            res["disconnected_stdio_pipes"] = True
    except (subprocess.CalledProcessError, OSError):
        pass
    try:
        net_out = subprocess.check_output(
            ["lsof", "-a", "-p", str(pid), "-iTCP", "-n", "-P"],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
        )
        for ln in net_out.splitlines()[1:]:
            if "(LISTEN)" in ln:
                m = re.search(r":(\d+)\s+\(LISTEN\)", ln)
                if m:
                    res["listening_ports"].append(int(m.group(1)))
            elif "(ESTABLISHED)" in ln:
                res["established_tcp"].append(ln.split()[-2] if len(ln.split()) >= 2 else "established")
    except (subprocess.CalledProcessError, OSError):
        pass
    return res


def get_memory_snapshot() -> dict[str, Any]:
    snap: dict[str, Any] = {
        "pressure_level": None,
        "pressure_label": "unknown",
        "memorystatus_level_pct": None,
        "swap_total_mb": None,
        "swap_used_mb": None,
        "swap_free_mb": None,
    }
    try:
        out = subprocess.check_output(
            ["sysctl", "kern.memorystatus_vm_pressure_level", "kern.memorystatus_level", "vm.swapusage"],
            text=True,
            errors="replace",
            stderr=subprocess.DEVNULL,
        )
        for ln in out.splitlines():
            if ln.startswith("kern.memorystatus_vm_pressure_level:"):
                lvl = int(ln.split(":", 1)[1].strip())
                snap["pressure_level"] = lvl
                snap["pressure_label"] = {1: "normal", 2: "warn", 4: "critical"}.get(lvl, f"level-{lvl}")
            elif ln.startswith("kern.memorystatus_level:"):
                snap["memorystatus_level_pct"] = int(ln.split(":", 1)[1].strip())
            elif ln.startswith("vm.swapusage:"):
                for key, field in (("total", "swap_total_mb"), ("used", "swap_used_mb"), ("free", "swap_free_mb")):
                    m = re.search(rf"{key}\s*=\s*([0-9.]+)M", ln)
                    if m:
                        snap[field] = float(m.group(1))
    except (subprocess.CalledProcessError, OSError, ValueError):
        pass
    return snap


def _collect_descendants(root_pids: set[int], children_map: dict[int, list[int]]) -> set[int]:
    out = set(root_pids)
    stack = list(root_pids)
    while stack:
        cur = stack.pop()
        for ch in children_map.get(cur, ()):
            if ch not in out:
                out.add(ch)
                stack.append(ch)
    return out


def discover_lineage_marked_children(
    *,
    owner_pid: int,
    owner_start_time: str,
    owner_comm: str | None,
    run_id: str,
    started_epoch: float,
) -> list[dict[str, Any]]:
    """Find ONLY transitive descendants of the verified owner_pid carrying exact run_id marker.

    NEVER matches unrelated processes or PPID=1 orphans even if they forge the marker flag.
    """
    if not run_id or owner_pid <= 1 or not owner_start_time:
        return []
    uid = os.getuid()
    procs = list_user_processes(uid=uid, include_args=True)
    by_pid = {p["pid"]: p for p in procs}
    owner = by_pid.get(owner_pid)
    if not owner or owner["stat"].startswith("Z"):
        return []
    if normalize_lstart(owner["start_time"]) != normalize_lstart(owner_start_time):
        return []
    if not _comm_matches(owner_comm, owner.get("comm_base")):
        return []

    children_map: dict[int, list[int]] = {}
    for p in procs:
        children_map.setdefault(p["ppid"], []).append(p["pid"])

    descendants = _collect_descendants({owner_pid}, children_map)
    descendants.discard(owner_pid)
    min_start = started_epoch - 2.0 if started_epoch > 0 else 0.0
    self_pid = os.getpid()

    found: list[dict[str, Any]] = []
    for dpid in sorted(descendants):
        if dpid in (self_pid, 0, 1):
            continue
        p = by_pid.get(dpid)
        if not p or p["stat"].startswith("Z"):
            continue
        if p["meta"].get("run_marker") == run_id:
            st = p.get("start_time_epoch")
            if st is None or st >= min_start:
                info = get_proc_info(dpid)
                if info and not info["stat"].startswith("Z"):
                    found.append({
                        "pid": dpid,
                        "start_time": info["start_time"],
                        "comm": info["comm_base"],
                        "pgid": info["pgid"],
                        "role": "marker-descendant",
                    })
    return found


def find_owned_processes(
    run_record: dict[str, Any],
    *,
    live_supervisor_pgid_sweep: bool = False,
) -> dict[int, dict[str, Any]]:
    """Fail-closed ownership resolution.

    NEVER matches solely on a command-line marker or PPID=1.
    Matches ONLY:
      1. Verified root `pid` (`uid` + `UTC lstart` + `comm`) + live descendants.
      2. Verified pinned `owned_pids` entries (`uid` + `UTC lstart` + `comm`) + live descendants.
      3. Isolated `pgid` members ONLY when `isolated_pgid=True` AND either:
         - the verified group leader (`root`) is still alive, OR
         - `live_supervisor_pgid_sweep=True` (strictly inside the active `run_supervised()`
           immediately upon child exit, never from stale registry recovery),
         AND `start_time_epoch >= started_epoch - 2.0`.
    """
    uid = os.getuid()
    procs = list_user_processes(uid=uid, include_args=False)
    by_pid = {p["pid"]: p for p in procs}
    children_map: dict[int, list[int]] = {}
    for p in procs:
        children_map.setdefault(p["ppid"], []).append(p["pid"])

    started_epoch = float(run_record.get("started_epoch") or 0)
    min_start = started_epoch - 2.0 if started_epoch > 0 else 0.0
    supervisor_pid = run_record.get("supervisor_pid")
    owner_pid = run_record.get("owner_pid")
    self_pid = os.getpid()

    matched_roots: set[int] = set()

    # 1. Verified root PID.
    root_pid = run_record.get("pid")
    root_lstart = normalize_lstart(run_record.get("start_time"))
    root_comm = run_record.get("comm")
    root_alive_verified = False
    if isinstance(root_pid, int) and root_pid > 1 and root_lstart and root_pid in by_pid:
        p = by_pid[root_pid]
        if (
            not p["stat"].startswith("Z")
            and normalize_lstart(p["start_time"]) == root_lstart
            and _comm_matches(root_comm, p.get("comm_base"))
        ):
            matched_roots.add(root_pid)
            root_alive_verified = True

    # 2. Verified pinned owned_pids.
    for item in run_record.get("owned_pids") or []:
        opid = item.get("pid")
        olstart = normalize_lstart(item.get("start_time"))
        ocomm = item.get("comm")
        if not isinstance(opid, int) or opid <= 1 or not olstart or opid not in by_pid:
            continue
        p = by_pid[opid]
        if (
            not p["stat"].startswith("Z")
            and normalize_lstart(p["start_time"]) == olstart
            and _comm_matches(ocomm, p.get("comm_base"))
        ):
            matched_roots.add(opid)

    # 3. Isolated PGID members ONLY while the verified group leader is alive, OR during
    #    immediate teardown inside the active owning supervisor process.
    if (
        run_record.get("isolated_pgid")
        and run_record.get("pgid")
        and (root_alive_verified or (live_supervisor_pgid_sweep and supervisor_pid == self_pid))
    ):
        pgid = int(run_record["pgid"])
        for p in procs:
            if p["pid"] in (self_pid, supervisor_pid, owner_pid, 0, 1):
                continue
            if p["pgid"] == pgid and not p["stat"].startswith("Z"):
                st = p.get("start_time_epoch")
                if st is None or st >= min_start:
                    matched_roots.add(p["pid"])

    all_owned = _collect_descendants(matched_roots, children_map)
    for protected in (self_pid, supervisor_pid, owner_pid, 0, 1):
        if protected is not None:
            all_owned.discard(protected)
    # Use untruncated get_proc_info for accurate comm_base before any destructive action.
    return {pid: by_pid[pid] for pid in all_owned if pid in by_pid}


def _allowed_temp_parents() -> list[str]:
    parents = {os.path.realpath(tempfile.gettempdir()), os.path.realpath("/tmp"), "/private/tmp"}
    return sorted(parents)


def is_safe_owned_temp_path(path_str: str, run_id: str) -> bool:
    """Strictly fail-closed temp-path validation against symlinks, traversal, and wildcards.

    Requires:
      - Non-empty high-entropy `run_id` substring in the exact target basename.
      - Target's IMMEDIATE parent directory resolves (without symlink) to system temp root.
      - Target exists as a real directory (not a symlink) owned by current UID.
    """
    if not path_str or not run_id or len(run_id) < 12:
        return False
    try:
        # Never follow the final path component symlink!
        raw = Path(path_str).expanduser()
        if raw.name in ("", ".", ".."):
            return False
        if run_id not in raw.name:
            return False
        parent_real = os.path.realpath(str(raw.parent))
        if parent_real not in _allowed_temp_parents():
            return False
        st = os.lstat(raw)
        if stat.S_ISLNK(st.st_mode):
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid != os.getuid():
            return False
        # Double-check target itself is not root or home.
        if os.path.realpath(str(raw)) in ("/", os.path.realpath(str(Path.home()))):
            return False
        return True
    except OSError:
        return False


def safe_remove_temp_path(path_str: str, run_id: str) -> bool:
    """Remove a strictly validated owned temp directory; fails closed on any ambiguity.

    Performs two `lstat` checks (before opening and immediately verifying matching
    `(st_dev, st_ino, st_uid)` non-symlink directory) to resist symlink substitution
    and path replacement races.
    """
    if not is_safe_owned_temp_path(path_str, run_id):
        return False
    try:
        st_before = os.lstat(path_str)
        if stat.S_ISLNK(st_before.st_mode) or not stat.S_ISDIR(st_before.st_mode):
            return False
        if st_before.st_uid != os.getuid():
            return False
        # Verify parent dir fd and immediate target identity again prior to removal.
        parent = os.path.dirname(path_str)
        base = os.path.basename(path_str)
        pfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            st_check = os.lstat(base, dir_fd=pfd)
            if (
                stat.S_ISLNK(st_check.st_mode)
                or not stat.S_ISDIR(st_check.st_mode)
                or st_check.st_uid != os.getuid()
                or (st_check.st_dev, st_check.st_ino) != (st_before.st_dev, st_before.st_ino)
            ):
                return False
        finally:
            os.close(pfd)
        shutil.rmtree(path_str)
        return True
    except OSError:
        return False


def _signal_verified_pids(
    targets: dict[int, dict[str, Any]],
    sig_num: int,
) -> list[int]:
    """Send signal individually ONLY after re-verifying (uid, pid, UTC lstart, comm). Never killpg."""
    sent: list[int] = []
    for pid, pinfo in list(targets.items()):
        if pid <= 1 or pid == os.getpid():
            continue
        if verify_pid_identity(pid, pinfo.get("start_time"), expected_comm=pinfo.get("comm_base")):
            try:
                os.kill(pid, sig_num)
                sent.append(pid)
            except OSError:
                pass
    return sent


def terminate_owned_tree(
    run_record: dict[str, Any],
    *,
    grace_seconds: float = 4.0,
    live_supervisor_pgid_sweep: bool = False,
) -> dict[str, Any]:
    """Gracefully terminate ONLY individually verified owned PIDs (SIGTERM -> grace -> SIGKILL)."""
    owned = find_owned_processes(run_record, live_supervisor_pgid_sweep=live_supervisor_pgid_sweep)
    if not owned:
        cleaned = [
            p for p in (run_record.get("temp_paths") or []) if safe_remove_temp_path(p, run_record["run_id"])
        ]
        return {
            "found": 0,
            "sigterm_sent": [],
            "sigkill_sent": [],
            "remaining": [],
            "cleaned_temp_paths": cleaned,
        }

    # First pass: SIGTERM individually re-verified PIDs.
    sigterm_sent = _signal_verified_pids(owned, _signal.SIGTERM)

    deadline = time.monotonic() + max(0.2, float(grace_seconds))
    while time.monotonic() < deadline:
        remaining = find_owned_processes(run_record, live_supervisor_pgid_sweep=live_supervisor_pgid_sweep)
        if not remaining:
            break
        # Catch any child spawned right before parent received SIGTERM.
        newly_spawned = {pid: p for pid, p in remaining.items() if pid not in sigterm_sent}
        if newly_spawned:
            sigterm_sent.extend(_signal_verified_pids(newly_spawned, _signal.SIGTERM))
        time.sleep(0.1)

    # Second pass: escalate stubborn verified owned PIDs to SIGKILL.
    sigkill_sent: list[int] = []
    still_alive = find_owned_processes(run_record, live_supervisor_pgid_sweep=live_supervisor_pgid_sweep)
    if still_alive:
        sigkill_sent = _signal_verified_pids(still_alive, _signal.SIGKILL)
        reap_deadline = time.monotonic() + 2.0
        while time.monotonic() < reap_deadline:
            if not find_owned_processes(run_record, live_supervisor_pgid_sweep=live_supervisor_pgid_sweep):
                break
            time.sleep(0.05)

    final_remaining = sorted(find_owned_processes(run_record, live_supervisor_pgid_sweep=live_supervisor_pgid_sweep).keys())
    cleaned_paths: list[str] = []
    if not final_remaining:
        for p in run_record.get("temp_paths") or []:
            if safe_remove_temp_path(p, run_record["run_id"]):
                cleaned_paths.append(p)
    return {
        "found": len(owned),
        "sigterm_sent": sorted(set(sigterm_sent)),
        "sigkill_sent": sorted(set(sigkill_sent)),
        "remaining": final_remaining,
        "cleaned_temp_paths": cleaned_paths,
    }
