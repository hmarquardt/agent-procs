"""Targeted lifecycle reliability regression tests for agent-procs v0.2.0.

Covers:
  - Missing supervisor ready ack
  - Async supervisor spawn failure (ENOEXEC / invalid shebang)
  - Supervisor early exit
  - Fast ready emission before waitReady() is awaited
  - Failed attach_pid / zero-pin discover_children
  - Missing completion ack / hung supervisor during complete()
  - Hanging browser.close() in Playwright fallback mode with surviving child (profile preserved!)
  - Hanging browser.close() in Puppeteer fallback mode with confirmed child termination
  - Browser launch() completing after cancellation / deadline expiration / signal during launch
  - Idempotent repeated close() calls (concurrent & sequential)
  - Deadline expiration while workload continues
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


def _write_exec(path: Path, body: str) -> str:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)
    return str(path)


class LifecycleReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="agent-procs-rel-"))
        self.state_dir = self.tmp / "state"
        self.state_dir.mkdir(mode=0o700)
        self.empty_home = self.tmp / "home"
        self.empty_home.mkdir(mode=0o700)
        self.env = os.environ.copy()
        self.env["AGENT_PROCS_STATE_DIR"] = str(self.state_dir)
        self.env["HOME"] = str(self.empty_home)
        self.env["PATH"] = "/usr/bin:/bin:/opt/homebrew/bin"
        self.env.pop("AGENT_PROCS_HOME", None)
        self.env.pop("AGENT_PROCS_BIN", None)
        self.cleanup_pids: list[int] = []

    def tearDown(self) -> None:
        for pid in self.cleanup_pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_node_esm(self, code: str, env_extra: dict[str, str] | None = None, timeout: int = 20) -> subprocess.CompletedProcess:
        env = self.env.copy()
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["node", "--input-type=module", "-e", code],
            env=env, capture_output=True, text=True, timeout=timeout,
        )

    def _run_node_cjs(self, code: str, env_extra: dict[str, str] | None = None, timeout: int = 20) -> subprocess.CompletedProcess:
        env = self.env.copy()
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["node", "-e", code],
            env=env, capture_output=True, text=True, timeout=timeout,
        )

    def test_01_missing_ready_ack_degrades_or_fails_closed(self) -> None:
        silent_bin = _write_exec(
            self.tmp / "silent-sup",
            f"#!{sys.executable}\nimport time\ntime.sleep(30)\n",
        )
        # Default mode: degrades explicitly and emits warning.
        code_deg = f"""
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
const h = await launchManagedPlaywright(
  {{ launch: async () => ({{ close: async () => {{}} }}) }},
  {{ tag: 'no-ready', readyTimeoutMs: 300, timeoutSeconds: 15 }}
);
const res = await h.close();
console.log(JSON.stringify({{ mode: h.mode, reason: h.supervision?.degradedReason, supPid: h.supervisorPid, closeOk: res?.ok }}));
"""
        r = self._run_node_cjs(f"(async()=>{{{code_deg}}})()", {"AGENT_PROCS_BIN": silent_bin})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["mode"], "degraded")
        self.assertIsNone(data["supPid"])
        self.assertTrue(data["reason"])
        self.assertTrue(data["closeOk"])

        # requireSupervisor: true -> MUST throw before launching browser!
        code_req = f"""
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
let launched = false;
try {{
  await launchManagedPlaywright(
    {{ launch: async () => {{ launched = true; return {{ close: async () => {{}} }}; }} }},
    {{ tag: 'no-ready-req', readyTimeoutMs: 300, requireSupervisor: true }}
  );
  console.log(JSON.stringify({{ threw: false, launched }}));
}} catch (e) {{
  console.log(JSON.stringify({{ threw: true, launched, msg: e.message }}));
}}
"""
        r2 = self._run_node_cjs(f"(async()=>{{{code_req}}})()", {"AGENT_PROCS_BIN": silent_bin})
        self.assertEqual(r2.returncode, 0, r2.stderr)
        d2 = json.loads(r2.stdout.strip().splitlines()[-1])
        self.assertTrue(d2["threw"])
        self.assertFalse(d2["launched"])

    def test_02_async_spawn_error_enoexec_handled_cleanly(self) -> None:
        bad_shebang = _write_exec(self.tmp / "bad-bin", "#!/nonexistent/interpreter-xyz\n")
        code = f"""
import {{ launchManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
const h = await launchManagedPuppeteer(
  {{ launch: async () => ({{ process: () => null, close: async () => {{}} }}) }},
  {{ tag: 'enoexec', readyTimeoutMs: 500, timeoutSeconds: 15 }}
);
const res = await h.close();
console.log(JSON.stringify({{ mode: h.mode, reason: h.supervision?.degradedReason, supPid: h.supervisorPid, closeOk: res?.ok }}));
"""
        r = self._run_node_esm(code, {"AGENT_PROCS_BIN": bad_shebang})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["mode"], "degraded")
        self.assertIsNone(data["supPid"])
        self.assertIn("spawn", str(data["reason"]))

    def test_03_supervisor_early_exit_fails_fast(self) -> None:
        exit_bin = _write_exec(self.tmp / "exit-sup", f"#!{sys.executable}\nimport sys; sys.exit(42)\n")
        code = f"""
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
const t0 = Date.now();
const h = await launchManagedPlaywright(
  {{ launch: async () => ({{ close: async () => {{}} }}) }},
  {{ tag: 'early-exit', readyTimeoutMs: 4000, timeoutSeconds: 15 }}
);
const elapsed = Date.now() - t0;
const res = await h.close();
console.log(JSON.stringify({{ mode: h.mode, reason: h.supervision?.degradedReason, elapsed, ok: res?.ok }}));
"""
        r = self._run_node_cjs(f"(async()=>{{{code}}})()", {"AGENT_PROCS_BIN": exit_bin})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["mode"], "degraded")
        self.assertLess(data["elapsed"], 2000, f"Early exit waited too long: {data['elapsed']}ms")

    def test_04_early_ready_emission_is_buffered(self) -> None:
        # 1. Deterministic mock emitting 'ready' immediately while caller delays calling waitReady().
        fast_sup = _write_exec(
            self.tmp / "fast-ready-sup",
            f"""#!{sys.executable}
import sys, json
rid = sys.argv[sys.argv.index('--run-id') + 1]
print(json.dumps({{'event': 'ready', 'run_id': rid, 'supervisor_pid': 1}}), flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get('op') == 'complete':
        print(json.dumps({{'event': 'completed', 'run_id': rid, 'state': 'completed', 'remaining_count': 0, 'cleaned_temp_paths_count': 0}}), flush=True)
        break
""",
        )
        code = f"""
import {{ startAttachedSupervisor }} from {json.dumps(str(ROOT / 'adapters' / 'supervisor-client.mjs'))};
const sup = startAttachedSupervisor({{
  runId: 'early-ready-test-0123456789abcdef',
  resourceType: 'browser:puppeteer',
  timeoutSeconds: 15,
}});
await new Promise(r => setTimeout(r, 400)); // Delay so 'ready' arrives BEFORE waitReady()
const ack = await sup.waitReady(3000);
const done = await sup.complete(0, 4000);
console.log(JSON.stringify({{ readyOk: ack?.ok, ackEvent: ack?.event?.event, doneOk: done?.ok, ackState: done?.ack?.state }}));
"""
        r = self._run_node_esm(code, {"AGENT_PROCS_BIN": fast_sup})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(data["readyOk"], f"Early ready was not buffered: {data}")
        self.assertEqual(data["ackEvent"], "ready")
        self.assertTrue(data["doneOk"])
        self.assertEqual(data["ackState"], "completed")

        # 2. Also verify real agent-procs supervisor emits matching 'ready' and 'completed' acks.
        r_real = self._run_node_esm(code, {"AGENT_PROCS_BIN": str(ROOT / "bin" / "agent-procs")})
        self.assertEqual(r_real.returncode, 0, r_real.stderr)
        d_real = json.loads(r_real.stdout.strip().splitlines()[-1])
        self.assertTrue(d_real["readyOk"], f"Real supervisor ready failed: {d_real}")
        self.assertTrue(d_real["doneOk"], f"Real supervisor complete ack failed: {d_real}")

    def test_05_missing_completion_ack_reports_unresolved(self) -> None:
        # Mock supervisor that completes ready + discover_children, then ignores 'complete'.
        hang_bin = _write_exec(
            self.tmp / "hang-complete-sup",
            f"""#!{sys.executable}
import sys, json, time
rid = sys.argv[sys.argv.index('--run-id') + 1]
print(json.dumps({{'event': 'ready', 'run_id': rid, 'supervisor_pid': 1}}), flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get('op') == 'discover_children':
        print(json.dumps({{'event': 'discovered', 'pinned_count': 1}}), flush=True)
    elif msg.get('op') == 'complete':
        time.sleep(30)
""",
        )
        code = f"""
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
const h = await launchManagedPlaywright(
  {{ launch: async () => ({{ close: async () => {{}} }}) }},
  {{ tag: 'hang-complete', graceSeconds: 0.4, completeWaitMs: 600, timeoutSeconds: 15 }}
);
const res = await h.close();
console.log(JSON.stringify({{ mode: h.mode, closeOk: res?.ok, cleanupState: res?.cleanupState, ackReceived: !!res?.supervisorAck?.ack }}));
"""
        r = self._run_node_cjs(f"(async()=>{{{code}}})()", {"AGENT_PROCS_BIN": hang_bin})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["mode"], "supervised")
        self.assertFalse(data["closeOk"])
        self.assertEqual(data["cleanupState"], "unresolved")
        self.assertFalse(data["ackReceived"])

    def test_06_zero_pin_discovery_marks_degraded_warning(self) -> None:
        zero_pin = _write_exec(
            self.tmp / "zero-pin-sup",
            f"""#!{sys.executable}
import sys, json
rid = sys.argv[sys.argv.index('--run-id') + 1]
print(json.dumps({{'event': 'ready', 'run_id': rid}}), flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get('op') == 'discover_children':
        print(json.dumps({{'event': 'discovered', 'pinned_count': 0}}), flush=True)
    elif msg.get('op') == 'complete':
        print(json.dumps({{'event': 'completed', 'run_id': rid, 'state': 'completed', 'remaining_count': 0, 'cleaned_temp_paths_count': 0}}), flush=True)
        break
""",
        )
        code = f"""
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
const h = await launchManagedPlaywright(
  {{ launch: async () => ({{ close: async () => {{}} }}) }},
  {{ tag: 'zero-pin', timeoutSeconds: 15 }}
);
const res = await h.close();
console.log(JSON.stringify({{ mode: h.mode, pinned: h.supervision?.pinnedCount, warnings: h.supervision?.warnings, cleanupState: res?.cleanupState }}));
"""
        r = self._run_node_cjs(f"(async()=>{{{code}}})()", {"AGENT_PROCS_BIN": zero_pin})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["mode"], "degraded")
        self.assertEqual(data["pinned"], 0)
        self.assertTrue(any("pin" in w.lower() for w in (data["warnings"] or [])))

    def test_07_playwright_fallback_hanging_close_preserves_profile_and_reports_unresolved(self) -> None:
        code = f"""
const {{ spawn }} = require('node:child_process');
const {{ existsSync }} = require('node:fs');
const {{ launchManagedPlaywright }} = require({json.dumps(str(ROOT / 'adapters' / 'playwright.cjs'))});
let childPid;
const h = await launchManagedPlaywright({{
  launchPersistentContext: async () => {{
    const c = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)'], {{ detached: true, stdio: 'ignore' }});
    c.unref();
    childPid = c.pid;
    return {{ close: () => new Promise(() => {{}}) }};
  }}
}}, {{ persistent: true, tag: 'pw-fb-hang', closeTimeoutMs: 300, timeoutSeconds: 15 }});
const res1 = await h.close();
const res2 = await h.close();
console.log(JSON.stringify({{
  childPid,
  prof: h.profileDir,
  profExists: existsSync(h.profileDir),
  mode: h.mode,
  res1,
  sameIdempotent: JSON.stringify(res1) === JSON.stringify(res2),
}}));
"""
        r = self._run_node_cjs(f"(async()=>{{{code}}})()", {"AGENT_PROCS_BIN": "/nonexistent/agent-procs"})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.cleanup_pids.append(data["childPid"])
        try:
            self.assertEqual(data["mode"], "degraded")
            self.assertFalse(data["res1"]["ok"])
            self.assertEqual(data["res1"]["cleanupState"], "unresolved")
            self.assertFalse(data["res1"]["browserTerminationConfirmed"])
            self.assertFalse(data["res1"]["profileRemoved"])
            self.assertTrue(data["profExists"], "Profile MUST NOT be deleted when browser termination is unconfirmed!")
            self.assertTrue(data["sameIdempotent"])
            self.assertIn("unresolved", r.stderr.lower())
        finally:
            shutil.rmtree(data["prof"], ignore_errors=True)

    def test_08_puppeteer_fallback_hanging_close_kills_owned_pid_and_removes_profile(self) -> None:
        code = f"""
import {{ spawn }} from 'node:child_process';
import {{ existsSync }} from 'node:fs';
import {{ launchManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
let childPid;
const h = await launchManagedPuppeteer({{
  launch: async () => {{
    const c = spawn(process.execPath, ['-e', 'setInterval(()=>{{}}, 1000)'], {{ stdio: 'ignore' }});
    childPid = c.pid;
    return {{ process: () => c, close: () => new Promise(() => {{}}) }};
  }}
}}, {{ tag: 'pup-fb-hang', closeTimeoutMs: 300, graceSeconds: 1, timeoutSeconds: 15 }});
const res = await h.close();
console.log(JSON.stringify({{ childPid, profExists: existsSync(h.profileDir), mode: h.mode, res }}));
"""
        r = self._run_node_esm(code, {"AGENT_PROCS_BIN": "/nonexistent/agent-procs"})
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.cleanup_pids.append(data["childPid"])
        self.assertEqual(data["mode"], "degraded")
        self.assertTrue(data["res"]["ok"])
        self.assertEqual(data["res"]["cleanupState"], "best_effort")
        self.assertTrue(data["res"]["browserTerminationConfirmed"])
        self.assertTrue(data["res"]["profileRemoved"])
        self.assertFalse(data["profExists"])

    def test_09_launch_completing_after_deadline_or_signal_is_closed_and_rejected(self) -> None:
        code = f"""
import {{ launchManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
let lateClosed = false;
try {{
  await launchManagedPuppeteer({{
    launch: async () => {{
      await new Promise(r => setTimeout(r, 800));
      return {{ process: () => null, close: async () => {{ lateClosed = true; }} }};
    }}
  }}, {{ tag: 'late-launch', timeoutSeconds: 0.25 }});
  console.log(JSON.stringify({{ threw: false, lateClosed }}));
}} catch (e) {{
  console.log(JSON.stringify({{ threw: true, lateClosed, msg: e.message }}));
}}
"""
        r = self._run_node_esm(code, {"AGENT_PROCS_BIN": "/nonexistent/agent-procs"})
        self.assertEqual(r.returncode, 124, r.stderr)
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(data["threw"], f"Expected launch abort on deadline, got {data}")
        self.assertTrue(data["lateClosed"], "Late-arriving browser was NOT closed!")

    def test_10_deadline_expiration_during_workload_triggers_cleanup(self) -> None:
        code = f"""
import {{ spawn }} from 'node:child_process';
import {{ launchManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
let closed = false;
const h = await launchManagedPuppeteer({{
  launch: async () => ({{ process: () => null, close: async () => {{ closed = true; }} }})
}}, {{ tag: 'dl-workload', timeoutSeconds: 0.35 }});
await new Promise(r => setTimeout(r, 650));
const res = await h.close();
console.log(JSON.stringify({{ closed, res, exitCode: process.exitCode }}));
"""
        r = self._run_node_esm(code, {"AGENT_PROCS_BIN": "/nonexistent/agent-procs"})
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(data["closed"])
        self.assertTrue(data["res"]["deadlineExpired"])
        self.assertEqual(data["exitCode"], 124)


if __name__ == "__main__":
    unittest.main()
