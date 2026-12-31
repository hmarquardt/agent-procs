// Zero-dependency Node CommonJS client for the independent `agent-procs` supervisor (v0.2.0).
'use strict';

const { spawn, execFileSync } = require('node:child_process');
const { chmodSync, existsSync, lstatSync, mkdtempSync, realpathSync, rmSync, accessSync, constants } = require('node:fs');
const { homedir, tmpdir } = require('node:os');
const { basename, delimiter, dirname, join } = require('node:path');
const { randomBytes } = require('node:crypto');

function isExecutable(p) {
  try {
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveAgentProcsBin() {
  const candidates = [];
  if (process.env.AGENT_PROCS_BIN) candidates.push(process.env.AGENT_PROCS_BIN);
  if (process.env.AGENT_PROCS_HOME) candidates.push(join(process.env.AGENT_PROCS_HOME, 'bin', 'agent-procs'));
  if (process.env.PATH) {
    for (const dir of process.env.PATH.split(delimiter)) {
      if (dir) candidates.push(join(dir, 'agent-procs'));
    }
  }
  candidates.push(join(homedir(), '.local', 'bin', 'agent-procs'));
  candidates.push(join(homedir(), '.local', 'share', 'agent-procs', 'bin', 'agent-procs'));
  for (const c of candidates) {
    if (existsSync(c) && isExecutable(c)) return c;
  }
  return null;
}

function generateRunId(prefix = 'browser') {
  const safe = String(prefix).replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 20) || 'browser';
  const ts = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, 'Z');
  return `${safe}-${ts}-${process.pid}-${randomBytes(16).toString('hex')}`;
}

function createOwnedTempProfile(prefix, runId) {
  const safe = String(prefix || 'browser').replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 24) || 'browser';
  const parent = realpathSync(tmpdir());
  const dir = mkdtempSync(join(parent, `agent-procs-${safe}-${runId}-`));
  chmodSync(dir, 0o700);
  return dir;
}

function safeRemoveTempDir(dir, runId) {
  if (!dir || !runId || String(runId).length < 12) return false;
  try {
    const base = basename(dir);
    if (!base.includes(runId)) return false;
    const parentReal = realpathSync(dirname(dir));
    const allowed = new Set([realpathSync(tmpdir()), realpathSync('/tmp'), '/private/tmp']);
    if (!allowed.has(parentReal)) return false;
    const stBefore = lstatSync(dir);
    if (stBefore.isSymbolicLink() || !stBefore.isDirectory()) return false;
    if (typeof process.getuid === 'function' && stBefore.uid !== process.getuid()) return false;
    const stCheck = lstatSync(dir);
    if (
      stCheck.isSymbolicLink()
      || !stCheck.isDirectory()
      || stCheck.dev !== stBefore.dev
      || stCheck.ino !== stBefore.ino
    ) return false;
    rmSync(dir, { recursive: true, force: true });
    return true;
  } catch {
    return false;
  }
}

function getOwnerLstart(pid = process.pid) {
  try {
    return execFileSync('ps', ['-ww', '-p', String(pid), '-o', 'lstart='], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      env: { ...process.env, TZ: 'UTC', LC_ALL: 'C' },
    }).trim().replace(/\s+/g, ' ') || null;
  } catch {
    return null;
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function closeHttpServerBounded(server, timeoutMs = 2000) {
  if (!server) return true;
  try { server.closeAllConnections?.(); } catch {}
  try { server.closeIdleConnections?.(); } catch {}
  let raceTimer;
  let closed = false;
  await Promise.race([
    new Promise((res) => {
      try {
        if (server.listening === false) { closed = true; return res(); }
        server.close(() => { closed = true; res(); });
      } catch {
        res();
      }
    }),
    new Promise((res) => { raceTimer = setTimeout(res, timeoutMs); }),
  ]);
  clearTimeout(raceTimer);
  return closed || server.listening === false;
}

function startAttachedSupervisor({
  runId,
  resourceType = 'browser:automation',
  project = process.cwd(),
  agent = process.env.AGENT_PROCS_AGENT || undefined,
  timeoutSeconds = 300,
  graceSeconds = 4,
  summary = 'attached-browser',
} = {}) {
  const bin = resolveAgentProcsBin();
  if (!bin) return null;
  const args = [
    '_supervise-attached',
    '--run-id', runId,
    '--owner-pid', String(process.pid),
    '--resource-type', resourceType,
    '--project', project,
    '--timeout', String(timeoutSeconds),
    '--grace', String(graceSeconds),
    '--summary', summary,
  ];
  const lstart = getOwnerLstart(process.pid);
  if (lstart) args.push('--owner-lstart', lstart);
  if (agent) args.push('--agent', agent);

  let child;
  try {
    child = spawn(bin, args, {
      detached: true,
      stdio: ['pipe', 'pipe', 'ignore'],
      env: process.env,
    });
  } catch (err) {
    return {
      pid: null,
      isAlive: () => false,
      waitReady: async () => ({ ok: false, reason: `spawn_sync_error:${err?.code || err?.message || 'unknown'}`, spawnError: String(err) }),
      attachPid: async () => ({ ok: false, reason: 'supervisor_unavailable' }),
      discoverChildren: async () => ({ ok: false, reason: 'supervisor_unavailable', pinnedCount: 0 }),
      addTempPath() {},
      addPort() {},
      setDeadline() {},
      dispose() {},
      complete: async () => ({ ok: false, timedOut: false, ack: null, exited: true, remainingCount: null, cleanedTempPathsCount: 0 }),
    };
  }

  let outBuf = '';
  let spawnError = null;
  let exitInfo = null;
  let readyEvent = null;
  let completedEvent = null;
  let closed = false;
  let disposed = false;
  const waiters = [];

  const resolveWaiters = (pred, value) => {
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (pred(waiters[i])) {
        const w = waiters.splice(i, 1)[0];
        clearTimeout(w.timer);
        w.resolve(value);
      }
    }
  };

  child.on('error', (err) => {
    spawnError = err;
    exitInfo = exitInfo || { code: null, signal: null, spawnError: err?.code || err?.message || 'error' };
    resolveWaiters(() => true, { __terminal: true, spawnError, exitInfo });
  });
  child.on('exit', (code, sig) => {
    exitInfo = { code, signal: sig, spawnError: spawnError ? (spawnError.code || spawnError.message) : null };
    resolveWaiters(() => true, { __terminal: true, spawnError, exitInfo });
  });

  if (child.stdin) {
    child.stdin.on('error', () => {});
  }
  if (child.stdout) {
    child.stdout.on('data', (chunk) => {
      outBuf += chunk.toString('utf8');
      let idx;
      while ((idx = outBuf.indexOf('\n')) >= 0) {
        const line = outBuf.slice(0, idx).trim();
        outBuf = outBuf.slice(idx + 1);
        if (!line) continue;
        let evt;
        try { evt = JSON.parse(line); } catch { continue; }
        if (evt && evt.event === 'ready' && evt.run_id === runId && !readyEvent) {
          readyEvent = evt;
        }
        if (evt && evt.event === 'completed' && evt.run_id === runId && !completedEvent) {
          completedEvent = evt;
        }
        resolveWaiters((w) => w.pred(evt), evt);
      }
    });
    child.stdout.on('error', () => {});
    if (child.stdout.unref) child.stdout.unref();
  }
  if (child.stdin?.unref) child.stdin.unref();
  child.unref();

  const waitEvent = (pred, timeoutMs = 2500) => new Promise((resolve) => {
    if (spawnError || exitInfo) {
      return resolve({ __terminal: true, spawnError, exitInfo });
    }
    const timer = setTimeout(() => {
      const idx = waiters.findIndex((w) => w.timer === timer);
      if (idx >= 0) waiters.splice(idx, 1);
      resolve(null);
    }, timeoutMs);
    waiters.push({ pred, resolve, timer });
  });

  const send = (obj) => {
    if (closed || disposed || spawnError || exitInfo || !child.stdin || child.stdin.destroyed) return false;
    try {
      child.stdin.write(JSON.stringify(obj) + '\n');
      return true;
    } catch {
      return false;
    }
  };

  const dispose = () => {
    if (disposed) return;
    disposed = true;
    closed = true;
    try { child.stdin?.end(); } catch {}
    try { child.stdin?.destroy(); } catch {}
    try { child.stdout?.destroy(); } catch {}
    resolveWaiters(() => true, { __terminal: true, spawnError, exitInfo });
  };

  return {
    pid: child.pid || null,
    isAlive() {
      return !spawnError && !exitInfo && !disposed && !!child.pid;
    },
    async waitReady(timeoutMs = 3000) {
      if (readyEvent) return { ok: true, event: readyEvent };
      if (spawnError) {
        return { ok: false, reason: `spawn_error:${spawnError.code || spawnError.message}`, spawnError: String(spawnError), exitInfo };
      }
      if (exitInfo) {
        return { ok: false, reason: `early_exit:code=${exitInfo.code},signal=${exitInfo.signal}`, spawnError: null, exitInfo };
      }
      const res = await waitEvent((e) => e && e.event === 'ready' && e.run_id === runId, timeoutMs);
      if (readyEvent) return { ok: true, event: readyEvent };
      if (res && !res.__terminal && res.event === 'ready' && res.run_id === runId) {
        return { ok: true, event: res };
      }
      if (spawnError) {
        return { ok: false, reason: `spawn_error:${spawnError.code || spawnError.message}`, spawnError: String(spawnError), exitInfo };
      }
      if (exitInfo) {
        return { ok: false, reason: `early_exit:code=${exitInfo.code},signal=${exitInfo.signal}`, spawnError: null, exitInfo };
      }
      return { ok: false, reason: 'ready_timeout', spawnError: null, exitInfo: null };
    },
    async attachPid(pid, role = 'browser', comm = '', timeoutMs = 2000) {
      if (!Number.isInteger(pid) || pid <= 1) return { ok: false, reason: 'invalid_pid' };
      const p = waitEvent((e) => e && e.event === 'attached' && e.pid === pid, timeoutMs);
      if (!send({ op: 'attach_pid', pid, role, comm })) {
        return { ok: false, reason: 'send_failed' };
      }
      const res = await p;
      if (!res || res.__terminal) return { ok: false, reason: res ? 'supervisor_exited' : 'attach_timeout' };
      return { ok: res.ok === true, event: res, reason: res.ok ? null : (res.reason || 'attach_rejected') };
    },
    async discoverChildren(timeoutMs = 2500) {
      const p = waitEvent((e) => e && e.event === 'discovered', timeoutMs);
      if (!send({ op: 'discover_children' })) {
        return { ok: false, reason: 'send_failed', pinnedCount: 0 };
      }
      const res = await p;
      if (!res || res.__terminal) {
        return { ok: false, reason: res ? 'supervisor_exited' : 'discover_timeout', pinnedCount: 0 };
      }
      return { ok: true, pinnedCount: Number(res.pinned_count || 0), event: res };
    },
    addTempPath(path) {
      if (path) send({ op: 'add_temp_path', path });
    },
    addPort(port) {
      if (Number.isInteger(port) && port > 0 && port < 65536) send({ op: 'add_port', port });
    },
    setDeadline(secs) {
      if (typeof secs === 'number' && secs > 0) send({ op: 'set_deadline', timeout_seconds: secs });
    },
    dispose,
    async complete(exitCode = 0, waitMs = 5500) {
      if (closed && completedEvent) {
        return {
          ok: true,
          timedOut: false,
          ack: completedEvent,
          exited: !!exitInfo,
          remainingCount: Number(completedEvent.remaining_count ?? 0),
          cleanedTempPathsCount: Number(completedEvent.cleaned_temp_paths_count ?? 0),
        };
      }
      const ackWait = completedEvent
        ? Promise.resolve(completedEvent)
        : waitEvent((e) => e && e.event === 'completed' && e.run_id === runId, waitMs);
      send({ op: 'complete', exit_code: exitCode });
      closed = true;
      try { child.stdin?.end(); } catch {}

      const start = Date.now();
      const ackRes = await ackWait;
      const ack = completedEvent || (ackRes && !ackRes.__terminal && ackRes.event === 'completed' ? ackRes : null);

      while (!exitInfo && child.pid && Date.now() - start < waitMs) {
        try {
          process.kill(child.pid, 0);
        } catch {
          exitInfo = exitInfo || { code: null, signal: null, exited: true };
          break;
        }
        await sleep(50);
      }
      try { child.stdout?.destroy(); } catch {}

      const exited = !!exitInfo || !child.pid;
      const remainingCount = ack ? Number(ack.remaining_count ?? 0) : null;
      const cleanedTempPathsCount = ack ? Number(ack.cleaned_temp_paths_count ?? 0) : 0;
      const ok = !!ack && remainingCount === 0;
      return {
        ok,
        timedOut: !ack || !exited,
        ack,
        exited,
        remainingCount,
        cleanedTempPathsCount,
      };
    },
  };
}

function installSignalHandlers(cleanupFn) {
  let handling = false;
  const handlers = {};
  const onSig = (sig, code) => {
    if (handling) return;
    handling = true;
    Promise.resolve()
      .then(() => cleanupFn(code, sig))
      .finally(() => process.exit(code));
  };
  for (const [sig, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]]) {
    const fn = () => onSig(sig, code);
    handlers[sig] = fn;
    process.once(sig, fn);
  }
  return () => {
    for (const [sig, fn] of Object.entries(handlers)) {
      process.removeListener(sig, fn);
    }
  };
}

module.exports = {
  resolveAgentProcsBin,
  generateRunId,
  createOwnedTempProfile,
  safeRemoveTempDir,
  getOwnerLstart,
  sleep,
  closeHttpServerBounded,
  startAttachedSupervisor,
  installSignalHandlers,
};
