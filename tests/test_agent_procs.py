"""Automated lifecycle and security boundary tests for agent-procs v0.2.0.

Uses ONLY small synthetic Python/Node workloads and an isolated temporary
AGENT_PROCS_STATE_DIR. Never touches real user processes or state.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = str(ROOT / "bin" / "agent-procs")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_procs.procinfo import (  # noqa: E402
    get_proc_info,
    safe_remove_temp_path,
    sanitize_command_summary,
    terminate_owned_tree,
    verify_pid_identity,
)
from agent_procs.registry import (  # noqa: E402
    atomic_write_run,
    generate_run_id,
    make_run_record,
    read_run,
)


def _is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    info = get_proc_info(pid)
    return info is not None and not info["stat"].startswith("Z")


def _wait_dead(pid: int, timeout: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _is_alive(pid):
            return True
        time.sleep(0.1)
    return not _is_alive(pid)


class AgentProcsSecurityAndLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state_dir = Path(tempfile.mkdtemp(prefix="agent-procs-test-state-"))
        os.chmod(self.state_dir, 0o700)
        self.env = os.environ.copy()
        self.env["AGENT_PROCS_STATE_DIR"] = str(self.state_dir)
        self.env["AGENT_PROCS_BIN"] = BIN
        self.env["AGENT_PROCS_AGENT"] = "unittest"
        self.extra_procs: list[subprocess.Popen] = []
        self.extra_dirs: list[Path] = []

    def tearDown(self) -> None:
        for p in self.extra_procs:
            if p.stdout:
                try:
                    p.stdout.close()
                except OSError:
                    pass
            if p.poll() is None:
                try:
                    p.kill()
                    p.wait(timeout=2)
                except OSError:
                    pass
        for d in self.extra_dirs:
            shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(self.state_dir, ignore_errors=True)

    def _spawn_unrelated(self, extra_args: list[str] | None = None) -> subprocess.Popen:
        cmd = [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(60)"] + (extra_args or [])
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        # Wait until execve completes so ps sees the settled child executable identity.
        try:
            p.stdout.readline()
        except OSError:
            pass
        self.extra_procs.append(p)
        return p

    def test_01_normal_completion_and_temp_cleanup_and_permissions(self) -> None:
        rid = generate_run_id("norm")
        tdir = Path(tempfile.mkdtemp(prefix=f"agent-procs-{rid}-"))
        self.extra_dirs.append(tdir)
        res = subprocess.run(
            [
                BIN, "--state-dir", str(self.state_dir), "run",
                "--run-id", rid, "--timeout", "10", "--temp-path", str(tdir),
                "--", sys.executable, "-c", "print('ok')",
            ],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(tdir.exists())
        rec = read_run(rid, self.state_dir)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["schema_version"], 2)
        self.assertEqual(rec["state"], "completed")
        self.assertEqual(rec["exit_code"], 0)
        self.assertEqual(self.state_dir.stat().st_mode & 0o777, 0o700)
        rfile = self.state_dir / "runs" / f"{rid}.json"
        self.assertEqual(rfile.stat().st_mode & 0o777, 0o600)

    def test_02_exception_handling_playwright_and_puppeteer_adapters(self) -> None:
        unrelated = self._spawn_unrelated()
        script = f"""
import {{ spawn }} from 'node:child_process';
import {{ existsSync }} from 'node:fs';
import {{ withManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
import {{ withManagedPlaywright }} from {json.dumps(str(ROOT / 'adapters' / 'playwright.mjs'))};

function makeFakeBrowser(exposeProcess, markerArg) {{
  const child = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)', ...(markerArg ? ['--', markerArg] : [])], {{ stdio: 'ignore' }});
  return {{
    child,
    browser: {{
      ...(exposeProcess ? {{ process: () => child }} : {{}}),
      close: async () => {{ child.kill('SIGTERM'); }},
    }}
  }};
}}

let pupPid, pupProf, pwPid, pwProf;
try {{
  await withManagedPuppeteer({{
    launch: async (opts) => {{
      const m = opts.args.find(a => a.startsWith('--agent-procs-run-id='));
      const f = makeFakeBrowser(true, m);
      pupPid = f.child.pid;
      return f.browser;
    }}
  }}, {{ tag: 'pup-exc', timeoutSeconds: 15 }}, async (h) => {{
    pupProf = h.profileDir;
    throw new Error('boom-puppeteer');
  }});
  throw new Error('expected throw');
}} catch (e) {{
  if (e.message !== 'boom-puppeteer') throw e;
}}

try {{
  await withManagedPlaywright({{
    launchPersistentContext: async (_dir, opts) => {{
      const m = opts.args.find(a => a.startsWith('--agent-procs-run-id='));
      const f = makeFakeBrowser(false, m);
      pwPid = f.child.pid;
      return f.browser;
    }}
  }}, {{ persistent: true, tag: 'pw-exc', timeoutSeconds: 15 }}, async (h) => {{
    pwProf = h.profileDir;
    throw new Error('boom-playwright');
  }});
  throw new Error('expected throw');
}} catch (e) {{
  if (e.message !== 'boom-playwright') throw e;
}}

console.log(JSON.stringify({{ pupPid, pupProfExists: existsSync(pupProf), pwPid, pwProfExists: existsSync(pwProf) }}));
"""
        res = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            env=self.env, capture_output=True, text=True, timeout=25,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertFalse(data["pupProfExists"])
        self.assertFalse(data["pwProfExists"])
        self.assertTrue(_wait_dead(data["pupPid"]))
        self.assertTrue(_wait_dead(data["pwPid"]))
        self.assertTrue(_is_alive(unrelated.pid))

    def test_03_sigint_and_sigterm(self) -> None:
        for sig, name in ((signal.SIGINT, "sigint"), (signal.SIGTERM, "sigterm")):
            rid = generate_run_id(name)
            pid_file = self.state_dir / f"{name}.pid"
            sup = subprocess.Popen(
                [
                    BIN, "--state-dir", str(self.state_dir), "run",
                    "--run-id", rid, "--timeout", "30", "--grace", "1.0",
                    "--", sys.executable, "-c",
                    f"import os, time; open({str(pid_file)!r},'w').write(str(os.getpid())); time.sleep(60)",
                ],
                env=self.env,
            )
            self.extra_procs.append(sup)
            for _ in range(50):
                if pid_file.exists():
                    break
                time.sleep(0.05)
            self.assertTrue(pid_file.exists())
            child_pid = int(pid_file.read_text().strip())
            sup.send_signal(sig)
            rc = sup.wait(timeout=8)
            self.assertEqual(rc, 128 + sig)
            self.assertTrue(_wait_dead(child_pid))
            self.assertEqual(read_run(rid, self.state_dir)["state"], "interrupted")

    def test_04_parent_process_disappearance_sigkill(self) -> None:
        info_file = self.state_dir / "orphan-info.json"
        script = f"""
import {{ spawn }} from 'node:child_process';
import {{ writeFileSync }} from 'node:fs';
import {{ launchManagedPlaywright }} from {json.dumps(str(ROOT / 'adapters' / 'playwright.mjs'))};

await launchManagedPlaywright({{
  launch: async (opts) => {{
    const m = opts.args.find(a => a.startsWith('--agent-procs-run-id='));
    const child = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)', '--', m], {{ stdio: 'ignore' }});
    writeFileSync({json.dumps(str(info_file))}, JSON.stringify({{ childPid: child.pid, ownerPid: process.pid }}));
    return {{ close: async () => new Promise(() => {{}}) }};
  }}
}}, {{ tag: 'owner-kill', timeoutSeconds: 30, graceSeconds: 1 }});
setInterval(() => {{}}, 1000);
"""
        owner = subprocess.Popen(["node", "--input-type=module", "-e", script], env=self.env)
        self.extra_procs.append(owner)
        for _ in range(100):
            if info_file.exists():
                break
            time.sleep(0.05)
        self.assertTrue(info_file.exists())
        time.sleep(0.4)  # Wait for discoverChildren ack to pin lineage descendant.
        info = json.loads(info_file.read_text())
        child_pid = info["childPid"]
        self.assertTrue(_is_alive(child_pid))
        owner.kill()
        owner.wait(timeout=3)
        self.assertTrue(_wait_dead(child_pid, timeout=8.0), f"Orphaned child {child_pid} survived owner SIGKILL")

    def test_05_browser_close_timeout_puppeteer_and_playwright(self) -> None:
        script = f"""
import {{ spawn }} from 'node:child_process';
import {{ withManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
import {{ withManagedPlaywright }} from {json.dumps(str(ROOT / 'adapters' / 'playwright.mjs'))};

let pupPid, pwPid, pupAliveBefore, pwAliveBefore;
await withManagedPuppeteer({{
  launch: async (opts) => {{
    const m = opts.args.find(a => a.startsWith('--agent-procs-run-id='));
    const child = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)', '--', m], {{ stdio: 'ignore' }});
    pupPid = child.pid;
    return {{ process: () => child, close: () => new Promise(() => {{}}) }};
  }}
}}, {{ tag: 'pup-hang', closeTimeoutMs: 400, graceSeconds: 1, timeoutSeconds: 15 }}, async () => {{
  try {{ process.kill(pupPid, 0); pupAliveBefore = true; }} catch {{ pupAliveBefore = false; }}
}});

await withManagedPlaywright({{
  launch: async (opts) => {{
    const m = opts.args.find(a => a.startsWith('--agent-procs-run-id='));
    const child = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)', '--', m], {{ stdio: 'ignore' }});
    pwPid = child.pid;
    return {{ close: () => new Promise(() => {{}}) }};
  }}
}}, {{ tag: 'pw-hang', closeTimeoutMs: 400, graceSeconds: 1, timeoutSeconds: 15 }}, async () => {{
  try {{ process.kill(pwPid, 0); pwAliveBefore = true; }} catch {{ pwAliveBefore = false; }}
}});

console.log(JSON.stringify({{ pupPid, pwPid, pupAliveBefore, pwAliveBefore }}));
"""
        res = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            env=self.env, capture_output=True, text=True, timeout=25,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertTrue(data["pupAliveBefore"], "Fake Puppeteer child failed to stay alive before close()")
        self.assertTrue(data["pwAliveBefore"], "Fake Playwright child failed to stay alive before close()")
        self.assertTrue(_wait_dead(data["pupPid"], timeout=6.0))
        self.assertTrue(_wait_dead(data["pwPid"], timeout=6.0))

    def test_06_child_process_cleanup_grandchildren(self) -> None:
        gpid_file = self.state_dir / "grandchild.pid"
        rid = generate_run_id("grandchild")
        res = subprocess.run(
            [
                BIN, "--state-dir", str(self.state_dir), "run",
                "--run-id", rid, "--timeout", "10", "--grace", "1.0",
                "--", sys.executable, "-c",
                (
                    "import subprocess, sys, time; "
                    "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
                    f"open({str(gpid_file)!r},'w').write(str(p.pid)); "
                    "time.sleep(0.2)"
                ),
            ],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        gpid = int(gpid_file.read_text().strip())
        self.assertTrue(_wait_dead(gpid, timeout=4.0))

    def test_07_concurrent_independent_runs(self) -> None:
        unrelated = self._spawn_unrelated()
        p_timeout = subprocess.Popen(
            [BIN, "--state-dir", str(self.state_dir), "run", "--run-id", "conc-a", "--timeout", "1", "--grace", "0.5",
             "--", sys.executable, "-c", "import time; time.sleep(30)"],
            env=self.env,
        )
        p_ok1 = subprocess.Popen(
            [BIN, "--state-dir", str(self.state_dir), "run", "--run-id", "conc-b", "--timeout", "10",
             "--", sys.executable, "-c", "import time; time.sleep(2.2)"],
            env=self.env,
        )
        p_ok2 = subprocess.Popen(
            [BIN, "--state-dir", str(self.state_dir), "run", "--run-id", "conc-c", "--timeout", "10",
             "--", sys.executable, "-c", "import time; time.sleep(2.2)"],
            env=self.env,
        )
        self.extra_procs.extend([p_timeout, p_ok1, p_ok2])
        self.assertEqual(p_timeout.wait(timeout=8), 124)
        self.assertEqual(p_ok1.wait(timeout=10), 0)
        self.assertEqual(p_ok2.wait(timeout=10), 0)
        self.assertEqual(read_run("conc-a", self.state_dir)["state"], "timed_out")
        self.assertEqual(read_run("conc-b", self.state_dir)["state"], "completed")
        self.assertEqual(read_run("conc-c", self.state_dir)["state"], "completed")
        self.assertTrue(_is_alive(unrelated.pid))

    def test_08_pid_reuse_and_stale_registry_entry(self) -> None:
        unrelated = self._spawn_unrelated()
        rec = make_run_record(
            run_id="stale-reuse-08",
            pid=unrelated.pid,
            ppid=1,
            pgid=unrelated.pid,
            isolated_pgid=False,
            start_time="Mon Jan 01 00:00:00 2020",
            comm="python3",
            owner_pid=None,
            owner_start_time=None,
            supervisor_pid=999999,
            supervisor_start_time="Mon Jan 01 00:00:00 2020",
            project="/tmp/fake",
            agent="unittest",
            resource_type="command",
            command_summary="fake",
            deadline_seconds=1.0,
            state="running",
        )
        atomic_write_run(rec, state_dir=self.state_dir)
        cleanup = terminate_owned_tree(rec, grace_seconds=0.5)
        self.assertEqual(cleanup["found"], 0)
        self.assertTrue(_is_alive(unrelated.pid))
        rep = json.loads(subprocess.check_output(
            [BIN, "--state-dir", str(self.state_dir), "report"], env=self.env, text=True
        ))
        stale = [s for s in rep["stale_registry_entries"] if s.get("run_id") == "stale-reuse-08"]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["reason"], "pid_reused")
        self.assertTrue(_is_alive(unrelated.pid))

    def test_09_unresponsive_child_escalates_to_sigkill(self) -> None:
        rid = generate_run_id("stubborn")
        pid_file = self.state_dir / "stubborn.pid"
        code = (
            "import os, signal, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"open({str(pid_file)!r},'w').write(str(os.getpid())); "
            "time.sleep(60)"
        )
        res = subprocess.run(
            [BIN, "--state-dir", str(self.state_dir), "run", "--run-id", rid, "--timeout", "1.0", "--grace", "0.5",
             "--", sys.executable, "-c", code],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 124)
        child_pid = int(pid_file.read_text().strip())
        self.assertTrue(_wait_dead(child_pid, timeout=3.0))
        rec = read_run(rid, self.state_dir)
        self.assertGreaterEqual(rec["cleanup"]["sigkill_count"], 1)

    def test_10_secret_redaction_and_unrelated_protection(self) -> None:
        unrelated = self._spawn_unrelated()
        fake_sk = "sk" + "-" + ("a" * 26)
        summary = sanitize_command_summary([
            "node", "https://user:pass@example.com/api?k=v", "--token=supersecret123",
            fake_sk, "secret-positional", "--port", "8080",
        ])
        self.assertNotIn("user:pass", summary)
        self.assertNotIn("supersecret123", summary)
        self.assertNotIn(fake_sk, summary)
        self.assertNotIn("secret-positional", summary)
        self.assertIn("--port 8080", summary)
        self.assertTrue(_is_alive(unrelated.pid))

    def test_11_configurable_deadlines(self) -> None:
        r_short = subprocess.run(
            [BIN, "--state-dir", str(self.state_dir), "run", "--timeout", "1", "--grace", "0.4",
             "--", sys.executable, "-c", "import time; time.sleep(20)"],
            env=self.env, capture_output=True, timeout=12,
        )
        self.assertEqual(r_short.returncode, 124)
        r_long = subprocess.run(
            [BIN, "--state-dir", str(self.state_dir), "run", "--timeout", "10",
             "--", sys.executable, "-c", "import time; time.sleep(0.3)"],
            env=self.env, capture_output=True, timeout=12,
        )
        self.assertEqual(r_long.returncode, 0)

    def test_12_readonly_commands_never_mutate_or_signal(self) -> None:
        live = self._spawn_unrelated()
        info = get_proc_info(live.pid)
        rec = make_run_record(
            run_id="readonly-active-12",
            pid=live.pid,
            ppid=info["ppid"],
            pgid=info["pgid"],
            isolated_pgid=False,
            start_time=info["start_time"],
            comm=info["comm_base"],
            owner_pid=os.getpid(),
            owner_start_time=get_proc_info(os.getpid())["start_time"],
            owner_comm=get_proc_info(os.getpid())["comm_base"],
            supervisor_pid=os.getpid(),
            supervisor_start_time=get_proc_info(os.getpid())["start_time"],
            supervisor_comm=get_proc_info(os.getpid())["comm_base"],
            project="/tmp/ro",
            agent="unittest",
            resource_type="command",
            command_summary="synthetic",
            deadline_seconds=120.0,
            state="running",
        )
        rpath = atomic_write_run(rec, state_dir=self.state_dir)
        before_mtime = rpath.stat().st_mtime_ns
        for subcmd in (["list", "--all"], ["status"], ["audit"], ["report"], ["verify-registry", "--json"]):
            out = subprocess.check_output(
                [BIN, "--state-dir", str(self.state_dir), *subcmd], env=self.env, text=True, timeout=15
            )
            if subcmd == ["report"]:
                parsed = json.loads(out)
                self.assertEqual(parsed["schema_version"], 2)
                self.assertTrue(parsed["read_only"])
                self.assertEqual(parsed["summary"]["active_and_owned"], 1)
        self.assertEqual(rpath.stat().st_mtime_ns, before_mtime)
        self.assertTrue(_is_alive(live.pid))

    def test_13_forged_marker_on_unrelated_process_fails_closed(self) -> None:
        # Spawn a completely unrelated process forging the EXACT run_id marker!
        rid = generate_run_id("forged")
        impostor = self._spawn_unrelated([f"--agent-procs-run-id={rid}"])
        self.assertTrue(_is_alive(impostor.pid))
        res = subprocess.run(
            [BIN, "--state-dir", str(self.state_dir), "run", "--run-id", rid, "--timeout", "10",
             "--", sys.executable, "-c", "import time; time.sleep(0.3)"],
            env=self.env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        # Impostor is NOT a descendant of the supervised command -> MUST SURVIVE!
        self.assertTrue(_is_alive(impostor.pid), "Forged-marker unrelated process was wrongly signaled!")

    def test_14_symlink_and_wildcard_temp_path_fails_closed(self) -> None:
        rid = generate_run_id("symtest")
        canary_dir = Path(tempfile.mkdtemp(prefix="canary-outside-", dir=str(self.state_dir)))
        canary_file = canary_dir / "keep.txt"
        canary_file.write_text("do-not-delete")
        # Create symlink in /tmp containing the exact run_id pointing to canary_dir.
        sym_path = Path(tempfile.gettempdir()) / f"agent-procs-{rid}-sym"
        os.symlink(str(canary_dir), str(sym_path))
        try:
            self.assertFalse(safe_remove_temp_path(str(sym_path), rid))
            self.assertTrue(canary_file.exists())
            # Also reject loose wildcard prefix without run_id.
            wild_dir = Path(tempfile.mkdtemp(prefix="unrelated-app-"))
            self.extra_dirs.append(wild_dir)
            self.assertFalse(safe_remove_temp_path(str(wild_dir), rid))
            self.assertTrue(wild_dir.exists())
        finally:
            sym_path.unlink(missing_ok=True)

    def test_15_tampered_world_readable_and_symlinked_registry_entries(self) -> None:
        runs_dir = self.state_dir / "runs"
        runs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(runs_dir, 0o700)
        bad_json = runs_dir / "bad-schema.json"
        bad_json.write_text(json.dumps({"schema_version": 2, "run_id": "bad-schema", "pid": "not-an-int"}))
        os.chmod(bad_json, 0o600)
        insecure = runs_dir / "world-readable.json"
        insecure.write_text(json.dumps({"schema_version": 2, "run_id": "world-readable", "state": "completed"}))
        os.chmod(insecure, 0o644)
        ext = self.state_dir / "external.json"
        ext.write_text("{}")
        sym = runs_dir / "symlinked.json"
        os.symlink(str(ext), str(sym))

        p = subprocess.run(
            [BIN, "--state-dir", str(self.state_dir), "verify-registry", "--json"],
            env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(p.returncode, 1)
        data = json.loads(p.stdout)
        self.assertFalse(data["healthy"])
        errors = " ".join(x["error"] for x in data["file_issues"])
        self.assertIn("invalid_pid", errors)
        self.assertIn("insecure_mode", errors)
        self.assertIn("symlink_refused", errors)

    def test_16_timezone_invariant_pid_identity(self) -> None:
        p = self._spawn_unrelated()
        info = get_proc_info(p.pid)
        orig_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/New_York"
            time.tzset()
            live_ny = get_proc_info(p.pid)
            self.assertTrue(
                verify_pid_identity(p.pid, info["start_time"], expected_comm=info["comm_base"]),
                f"Mismatch under NY TZ: recorded={info} live={live_ny}",
            )
            os.environ["TZ"] = "Asia/Tokyo"
            time.tzset()
            live_tk = get_proc_info(p.pid)
            self.assertTrue(
                verify_pid_identity(p.pid, info["start_time"], expected_comm=info["comm_base"]),
                f"Mismatch under Tokyo TZ: recorded={info} live={live_tk}",
            )
        finally:
            if orig_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = orig_tz
            time.tzset()

    def test_17_prune_is_nondestructive_and_skips_live_runs(self) -> None:
        live = self._spawn_unrelated()
        info = get_proc_info(live.pid)
        live_rec = make_run_record(
            run_id="prune-live-17",
            pid=live.pid, ppid=info["ppid"], pgid=info["pgid"], isolated_pgid=False,
            start_time=info["start_time"], comm=info["comm_base"],
            owner_pid=None, owner_start_time=None,
            supervisor_pid=os.getpid(), supervisor_start_time=get_proc_info(os.getpid())["start_time"],
            project="/tmp", agent="unittest", resource_type="command", command_summary="live",
            deadline_seconds=120.0, state="running",
        )
        old_rec = make_run_record(
            run_id="prune-old-17",
            pid=None, ppid=None, pgid=None, isolated_pgid=False, start_time=None,
            owner_pid=None, owner_start_time=None,
            supervisor_pid=999998, supervisor_start_time="Mon Jan 01 00:00:00 2020",
            project="/tmp", agent="unittest", resource_type="command", command_summary="old",
            deadline_seconds=1.0, state="completed",
        )
        live_path = atomic_write_run(live_rec, state_dir=self.state_dir)
        old_path = atomic_write_run(old_rec, state_dir=self.state_dir)
        # Backdate both files by 10 days; live MUST still be skipped!
        ten_days_ago = time.time() - 10 * 86400
        os.utime(live_path, (ten_days_ago, ten_days_ago))
        os.utime(old_path, (ten_days_ago, ten_days_ago))

        dry = json.loads(subprocess.check_output(
            [BIN, "--state-dir", str(self.state_dir), "prune", "--older-than-days", "7", "--dry-run", "--json"],
            env=self.env, text=True,
        ))
        self.assertIn("prune-old-17", dry["pruned_runs"])
        self.assertIn("prune-live-17", dry["skipped_live"])
        self.assertTrue(old_path.exists())
        self.assertTrue(live_path.exists())

        real = json.loads(subprocess.check_output(
            [BIN, "--state-dir", str(self.state_dir), "prune", "--older-than-days", "7", "--json"],
            env=self.env, text=True,
        ))
        self.assertIn("prune-old-17", real["pruned_runs"])
        self.assertFalse(old_path.exists())
        self.assertTrue(live_path.exists())
        self.assertTrue(_is_alive(live.pid))

    def test_18_adapter_fallback_when_cli_absent(self) -> None:
        empty_home = Path(tempfile.mkdtemp(prefix="agent-procs-empty-home-"))
        self.extra_dirs.append(empty_home)
        env = self.env.copy()
        env["HOME"] = str(empty_home)
        env["AGENT_PROCS_BIN"] = "/nonexistent/agent-procs"
        env["AGENT_PROCS_HOME"] = "/nonexistent/agent-procs-home"
        env["PATH"] = "/usr/bin:/bin:/opt/homebrew/bin"
        script = f"""
import {{ spawn }} from 'node:child_process';
import {{ existsSync }} from 'node:fs';
import {{ withManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
let pid, prof;
await withManagedPuppeteer({{
  launch: async () => {{
    const c = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)'], {{ stdio: 'ignore' }});
    pid = c.pid;
    return {{ process: () => c, close: () => new Promise(() => {{}}) }};
  }}
}}, {{ tag: 'fallback-test', closeTimeoutMs: 300, graceSeconds: 1 }}, async (h) => {{
  prof = h.profileDir;
  if (h.supervisorPid !== null) throw new Error('expected null supervisor in fallback mode');
}});
console.log(JSON.stringify({{ pid, profExists: existsSync(prof) }}));
"""
        res = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            env=env, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertFalse(data["profExists"])
        self.assertTrue(_wait_dead(data["pid"], timeout=5.0))

    def test_19_installer_and_uninstaller_preserve_unrelated_files(self) -> None:
        prefix = Path(tempfile.mkdtemp(prefix="agent-procs-prefix-"))
        self.extra_dirs.append(prefix)
        bin_dir = prefix / "bin"
        share_other = prefix / "share" / "unrelated-app"
        bin_dir.mkdir(parents=True)
        share_other.mkdir(parents=True)
        other_bin = bin_dir / "unrelated-tool"
        other_bin.write_text("#!/bin/sh\necho unrelated\n")
        other_share = share_other / "keep.txt"
        other_share.write_text("keep-me")

        install_sh = str(ROOT / "scripts" / "install.sh")
        uninstall_sh = str(ROOT / "scripts" / "uninstall.sh")

        r_inst = subprocess.run(
            ["bash", install_sh, "--prefix", str(prefix)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r_inst.returncode, 0, r_inst.stderr)
        self.assertTrue((bin_dir / "agent-procs").is_symlink())
        self.assertTrue((prefix / "share" / "agent-procs" / "agent_procs" / "__init__.py").is_file())
        self.assertTrue((prefix / "share" / "agent-procs" / "LICENSE").is_file())
        self.assertTrue(other_bin.exists())
        self.assertEqual(other_share.read_text(), "keep-me")

        # Verify installed copy works and reports matching version.
        r_ver = subprocess.run([str(bin_dir / "agent-procs"), "--version"], capture_output=True, text=True)
        self.assertEqual(r_ver.returncode, 0)
        self.assertIn("0.2.0", r_ver.stdout)

        # Uninstall must remove only agent-procs and preserve unrelated canary files.
        r_un = subprocess.run(
            ["bash", uninstall_sh, "--prefix", str(prefix)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(r_un.returncode, 0, r_un.stderr)
        self.assertFalse((bin_dir / "agent-procs").exists())
        self.assertFalse((prefix / "share" / "agent-procs").exists())
        self.assertTrue(other_bin.exists())
        self.assertEqual(other_share.read_text(), "keep-me")

        # Refuse to overwrite an existing unrelated non-symlink file at <prefix>/bin/agent-procs.
        fake_bin = bin_dir / "agent-procs"
        fake_bin.write_text("#!/bin/sh\necho unrelated-binary\n")
        r_refuse = subprocess.run(
            ["bash", install_sh, "--prefix", str(prefix)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(r_refuse.returncode, 0)
        self.assertEqual(fake_bin.read_text(), "#!/bin/sh\necho unrelated-binary\n")
        # Also refuse to uninstall an unrelated non-symlink file.
        r_un_refuse = subprocess.run(
            ["bash", uninstall_sh, "--prefix", str(prefix)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(r_un_refuse.returncode, 0)
        self.assertTrue(fake_bin.exists())


if __name__ == "__main__":
    unittest.main()
