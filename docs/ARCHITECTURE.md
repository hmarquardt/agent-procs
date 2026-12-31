# Architecture

`agent-procs` separates **resource supervision** (Python 3 stdlib) from **browser API integration** (thin zero-dependency Node.js adapters) so any coding agent or shell workflow shares one ownership model.

## Components

```text
Caller (Agent / Shell / Test Runner)
  │
  ├── CLI Mode: `agent-procs run -- <cmd>`
  │     └── supervisor.py::run_supervised()
  │           ├── installs SIGINT/SIGTERM/SIGHUP handlers before Popen()
  │           ├── writes "starting" record (schema v2, 0600)
  │           ├── spawns target in isolated session (start_new_session=True)
  │           ├── pins descendants while alive; sweeps verified owned PIDs on exit/timeout/owner-death
  │           └── atomically updates terminal state in registry
  │
  ├── Attached Browser Mode (Node.js adapters)
  │     ├── adapters/puppeteer.mjs   ── uses browser.process()?.pid + lineage discovery
  │     ├── adapters/playwright.cjs  ── never assumes browser.process(); uses lineage discovery only
  │     └── supervisor.py::run_attached_supervisor() (detached via setsid, stdin JSON-line IPC)
  │           ├── emits {"event":"ready"} before browser launch
  │           ├── pins corroborated descendants via attach_pid & discover_children while owner alive
  │           ├── survives abrupt owner SIGKILL (stdin EOF / owner identity check)
  │           └── fails closed on teardown: signals ONLY pinned verified PIDs + descendants
  │
  └── Read-Only & Maintenance Commands
        ├── list / status / audit / report  ── strictly read-only, zero signals, zero writes
        ├── verify-registry                 ── read-only dir/file/symlink/mode/schema integrity check
        └── prune                           ── explicit retention cleanup for dead/terminal JSONs only
```

## Playwright vs. Puppeteer API Boundary

- **Puppeteer / `puppeteer-core`** exposes `browser.process()?.pid` (a Node `ChildProcess`). The adapter sends `attach_pid` immediately after launch and also triggers `discover_children` to pin Chromium helper descendants.
- **Playwright** does **not** expose `browser.process()` on `Browser` or `BrowserContext`. The adapter injects a 128-bit `--agent-procs-run-id=<runId>` flag into launch options and calls `discover_children` right after `launch()` / `launchPersistentContext()` returns. The supervisor pins matching **transitive descendants of the verified owner PID**.

## Registry State Machine

```text
starting -> running -> stopping -> completed | failed | timed_out | interrupted | orphan_cleaned
```

## Handshake & Cleanup Reliability States

Adapters distinguish three supervision modes (`supervised`, `degraded`, `failed`) and three cleanup outcomes returned by idempotent `close()`:

- **`verified`**: Supervisor emitted `{"event":"completed"}` with `remaining_count === 0` after verifying pinned owned PIDs exited.
- **`best_effort`**: Degraded/fallback mode where `browser.close()` resolved or Puppeteer's owned `browser.process()?.pid` was confirmed exited.
- **`unresolved`**: Missing completion ack, remaining live PIDs, or hanging Playwright `browser.close()` without PID access. Emits a stderr warning and preserves any temp profile that may still be in use.

All transitions write atomically via sibling `.tmp.<pid>.<rand>` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`), `flush()` + `fsync()`, and `os.replace()` under per-run `fcntl.flock`.
