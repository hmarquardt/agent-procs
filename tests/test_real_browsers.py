"""Narrowly scoped real-browser integration tests for Playwright and Puppeteer.

Opt-in via AGENT_PROCS_REAL_BROWSER_TESTS=1 (skipped in fast CI/unit runs unless enabled).
Uses tiny about:blank / data: URLs, short deadlines, and isolated temp profiles.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = str(ROOT / "bin" / "agent-procs")
CHROME = os.environ.get("AGENT_PROCS_TEST_CHROME_PATH", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
PW_CHANNEL = os.environ.get("AGENT_PROCS_TEST_PW_CHANNEL", "chrome")
ENABLED = os.environ.get("AGENT_PROCS_REAL_BROWSER_TESTS") == "1"


def _find_descendants_or_marker(marker: str) -> list[int]:
    try:
        out = subprocess.check_output(
            ["ps", "-u", str(os.getuid()), "-o", "pid=,args="],
            text=True, errors="replace", stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, OSError):
        return []
    pids = []
    for ln in out.splitlines():
        if marker in ln and "ps -u" not in ln:
            parts = ln.strip().split(None, 1)
            if parts and parts[0].isdigit():
                pids.append(int(parts[0]))
    return pids


def _wait_marker_gone(marker: str, timeout: float = 8.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        left = _find_descendants_or_marker(marker)
        if not left:
            return []
        time.sleep(0.15)
    return _find_descendants_or_marker(marker)


def _wait_path_gone(path_str: str, timeout: float = 4.0) -> bool:
    p = Path(path_str)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not p.exists():
            return True
        time.sleep(0.1)
    return not p.exists()


@unittest.skipUnless(ENABLED and Path(CHROME).exists(), "Set AGENT_PROCS_REAL_BROWSER_TESTS=1 on macOS with Chrome")
class RealBrowserLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state_dir = Path(tempfile.mkdtemp(prefix="agent-procs-real-state-"))
        os.chmod(self.state_dir, 0o700)
        self.env = os.environ.copy()
        self.env["AGENT_PROCS_STATE_DIR"] = str(self.state_dir)
        self.env["AGENT_PROCS_BIN"] = BIN
        self.pw_node_path = os.environ.get("AGENT_PROCS_TEST_PW_DIR", "")
        self.pup_node_path = os.environ.get("AGENT_PROCS_TEST_PUP_DIR", "")

    def _require_pup_dir(self) -> None:
        if not self.pup_node_path or not (Path(self.pup_node_path) / "node_modules" / "puppeteer-core").is_dir():
            self.skipTest("Set AGENT_PROCS_TEST_PUP_DIR to a directory with puppeteer-core installed")

    def _require_pw_dir(self) -> None:
        if not self.pw_node_path or not (Path(self.pw_node_path) / "node_modules" / "playwright").is_dir():
            self.skipTest("Set AGENT_PROCS_TEST_PW_DIR to a directory with playwright installed")

    def tearDown(self) -> None:
        shutil.rmtree(self.state_dir, ignore_errors=True)

    def _run_node(self, code: str, timeout: int = 35) -> dict:
        res = subprocess.run(
            ["node", "--input-type=module", "-e", code],
            env=self.env, capture_output=True, text=True, timeout=timeout,
        )
        self.assertEqual(res.returncode, 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        return json.loads(res.stdout.strip().splitlines()[-1])

    def test_puppeteer_real_chrome_normal_exception_and_hang_close(self) -> None:
        self._require_pup_dir()
        code = f"""
import {{ createRequire }} from 'node:module';
import {{ existsSync }} from 'node:fs';
import {{ withManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
const req = createRequire({json.dumps(self.pup_node_path + '/package.json')});
const puppeteer = req('puppeteer-core');
const baseOpts = {{ executablePath: {json.dumps(CHROME)}, headless: true, args: ['--no-first-run'], defaultViewport: {{ width: 640, height: 480 }} }};

const runs = [];
// 1. Normal completion
await withManagedPuppeteer(puppeteer, {{ launchOptions: baseOpts, tag: 'rb-pup-ok', timeoutSeconds: 30 }}, async (h) => {{
  const p = await h.browser.newPage();
  await p.goto('data:text/html,<h1>ok</h1>');
  const title = await p.evaluate(() => document.querySelector('h1').textContent);
  runs.push({{ name: 'normal', runId: h.runId, prof: h.profileDir, title }});
}});
// 2. Deliberate exception
try {{
  await withManagedPuppeteer(puppeteer, {{ launchOptions: baseOpts, tag: 'rb-pup-err', timeoutSeconds: 30 }}, async (h) => {{
    runs.push({{ name: 'exception', runId: h.runId, prof: h.profileDir }});
    const p = await h.browser.newPage();
    await p.goto('about:blank');
    throw new Error('deliberate-pup-error');
  }});
}} catch (e) {{
  if (e.message !== 'deliberate-pup-error') throw e;
}}
// 3. Simulated hanging browser.close()
const hangPup = {{
  launch: async (opts) => {{
    const b = await puppeteer.launch(opts);
    return {{ process: () => b.process(), newPage: () => b.newPage(), close: () => new Promise(() => {{}}) }};
  }}
}};
await withManagedPuppeteer(hangPup, {{ launchOptions: baseOpts, tag: 'rb-pup-hang', closeTimeoutMs: 500, graceSeconds: 2, timeoutSeconds: 30 }}, async (h) => {{
  runs.push({{ name: 'hang_close', runId: h.runId, prof: h.profileDir }});
  const p = await h.browser.newPage();
  await p.goto('about:blank');
}});
console.log(JSON.stringify(runs.map(r => ({{ ...r, profExists: existsSync(r.prof) }}))));
"""
        runs = self._run_node(code, timeout=45)
        self.assertEqual(len(runs), 3)
        for r in runs:
            self.assertFalse(r["profExists"], f"{r['name']} left temp profile")
            left = _wait_marker_gone(f"--agent-procs-run-id={r['runId']}", timeout=8.0)
            self.assertEqual(left, [], f"{r['name']} left Chrome PIDs: {left}")

    def test_puppeteer_real_chrome_sigkill_owner_cleanup(self) -> None:
        self._require_pup_dir()
        info_file = self.state_dir / "rb-pup-kill.json"
        code = f"""
import {{ createRequire }} from 'node:module';
import {{ writeFileSync }} from 'node:fs';
import {{ launchManagedPuppeteer }} from {json.dumps(str(ROOT / 'adapters' / 'puppeteer.mjs'))};
const req = createRequire({json.dumps(self.pup_node_path + '/package.json')});
const puppeteer = req('puppeteer-core');
const h = await launchManagedPuppeteer(puppeteer, {{
  launchOptions: {{ executablePath: {json.dumps(CHROME)}, headless: true, args: ['--no-first-run'] }},
  tag: 'rb-pup-kill', timeoutSeconds: 30, graceSeconds: 2,
}});
const p = await h.browser.newPage();
await p.goto('about:blank');
writeFileSync({json.dumps(str(info_file))}, JSON.stringify({{ runId: h.runId, prof: h.profileDir, pid: h.browser.process()?.pid }}));
setInterval(() => {{}}, 1000);
"""
        owner = subprocess.Popen(["node", "--input-type=module", "-e", code], env=self.env)
        for _ in range(100):
            if info_file.exists():
                break
            time.sleep(0.1)
        self.assertTrue(info_file.exists(), "Real Puppeteer browser failed to launch")
        info = json.loads(info_file.read_text())
        owner.kill()  # Abrupt SIGKILL
        owner.wait(timeout=3)
        left = _wait_marker_gone(f"--agent-procs-run-id={info['runId']}", timeout=10.0)
        self.assertEqual(left, [], f"Real Chrome survived Puppeteer owner SIGKILL: {left}")
        self.assertTrue(_wait_path_gone(info["prof"], timeout=5.0), "Temp profile survived Puppeteer owner SIGKILL")

    def test_playwright_real_chrome_normal_exception_hang_and_sigkill(self) -> None:
        self._require_pw_dir()
        code = f"""
import {{ createRequire }} from 'node:module';
import {{ existsSync }} from 'node:fs';
import {{ withManagedPlaywright }} from {json.dumps(str(ROOT / 'adapters' / 'playwright.mjs'))};
const req = createRequire({json.dumps(self.pw_node_path + '/package.json')});
const {{ chromium }} = req('playwright');
const baseOpts = {{ ...( {json.dumps(PW_CHANNEL)} ? {{ channel: {json.dumps(PW_CHANNEL)} }} : {{}} ), headless: true }};

const runs = [];
// 1. Normal persistent context
await withManagedPlaywright(chromium, {{ persistent: true, launchOptions: baseOpts, tag: 'rb-pw-ok', timeoutSeconds: 30 }}, async (h) => {{
  const p = await h.context.newPage();
  await p.goto('data:text/html,<h1>pw-ok</h1>');
  runs.push({{ name: 'normal', runId: h.runId, prof: h.profileDir }});
}});
// 2. Deliberate exception
try {{
  await withManagedPlaywright(chromium, {{ persistent: true, launchOptions: baseOpts, tag: 'rb-pw-err', timeoutSeconds: 30 }}, async (h) => {{
    runs.push({{ name: 'exception', runId: h.runId, prof: h.profileDir }});
    const p = await h.context.newPage();
    await p.goto('about:blank');
    throw new Error('deliberate-pw-error');
  }});
}} catch (e) {{
  if (e.message !== 'deliberate-pw-error') throw e;
}}
// 3. Hanging close() (no browser.process() API!)
const hangPw = {{
  launchPersistentContext: async (dir, opts) => {{
    await chromium.launchPersistentContext(dir, opts);
    return {{ close: () => new Promise(() => {{}}) }};
  }}
}};
await withManagedPlaywright(hangPw, {{ persistent: true, launchOptions: baseOpts, tag: 'rb-pw-hang', closeTimeoutMs: 500, graceSeconds: 2, timeoutSeconds: 30 }}, async (h) => {{
  runs.push({{ name: 'hang_close', runId: h.runId, prof: h.profileDir }});
}});
console.log(JSON.stringify(runs.map(r => ({{ ...r, profExists: existsSync(r.prof) }}))));
"""
        runs = self._run_node(code, timeout=60)
        self.assertEqual(len(runs), 3)
        for r in runs:
            self.assertFalse(r["profExists"], f"{r['name']} left temp profile")
            left = _wait_marker_gone(f"--agent-procs-run-id={r['runId']}", timeout=10.0)
            self.assertEqual(left, [], f"{r['name']} left Chrome PIDs: {left}")

    def test_playwright_real_chrome_sigterm_and_sigkill_owner(self) -> None:
        self._require_pw_dir()
        # A. SIGTERM interruption
        info_term = self.state_dir / "rb-pw-term.json"
        code_term = f"""
import {{ createRequire }} from 'node:module';
import {{ writeFileSync }} from 'node:fs';
import {{ launchManagedPlaywright }} from {json.dumps(str(ROOT / 'adapters' / 'playwright.mjs'))};
const req = createRequire({json.dumps(self.pw_node_path + '/package.json')});
const {{ chromium }} = req('playwright');
const h = await launchManagedPlaywright(chromium, {{
  persistent: true, launchOptions: {{ ...( {json.dumps(PW_CHANNEL)} ? {{ channel: {json.dumps(PW_CHANNEL)} }} : {{}} ), headless: true }},
  tag: 'rb-pw-term', timeoutSeconds: 30, graceSeconds: 2,
}});
writeFileSync({json.dumps(str(info_term))}, JSON.stringify({{ runId: h.runId, prof: h.profileDir }}));
setInterval(() => {{}}, 1000);
"""
        p_term = subprocess.Popen(["node", "--input-type=module", "-e", code_term], env=self.env)
        for _ in range(100):
            if info_term.exists():
                break
            time.sleep(0.1)
        self.assertTrue(info_term.exists())
        iterm = json.loads(info_term.read_text())
        p_term.send_signal(signal.SIGTERM)
        p_term.wait(timeout=10)
        self.assertEqual(_wait_marker_gone(f"--agent-procs-run-id={iterm['runId']}", timeout=8.0), [])
        self.assertFalse(Path(iterm["prof"]).exists())

        # B. Abrupt SIGKILL owner
        info_kill = self.state_dir / "rb-pw-kill.json"
        code_kill = code_term.replace(str(info_term), str(info_kill)).replace("rb-pw-term", "rb-pw-kill")
        p_kill = subprocess.Popen(["node", "--input-type=module", "-e", code_kill], env=self.env)
        for _ in range(100):
            if info_kill.exists():
                break
            time.sleep(0.1)
        self.assertTrue(info_kill.exists())
        ikill = json.loads(info_kill.read_text())
        p_kill.kill()
        p_kill.wait(timeout=3)
        self.assertEqual(_wait_marker_gone(f"--agent-procs-run-id={ikill['runId']}", timeout=10.0), [])
        self.assertTrue(_wait_path_gone(ikill["prof"], timeout=5.0))


if __name__ == "__main__":
    unittest.main()
