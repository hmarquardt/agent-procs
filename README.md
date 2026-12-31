# agent-procs

Local, vendor-neutral agent process and resource lifecycle manager. Designed to prevent orphaned headless browsers, abandoned dev servers, and leaked build workers across coding agents and CLI automation — **without** touching unrelated processes, credentials, or system services.

- **Zero external Python dependencies** (Python 3.10+ standard library)
- **Zero-dependency Node.js adapters** for Puppeteer and Playwright
- **Fail-closed ownership** (`uid`, `pid`, UTC `lstart`, executable basename, and lineage corroboration)
- **Strictly read-only auditing** (`list`, `status`, `audit`, `report`, `verify-registry`)

## Platform Support Matrix

| Platform | Status | Notes |
| :--- | :--- | :--- |
| **macOS (Apple Silicon)** | **Verified** | Tested on macOS 27.0 (M2) with Python 3.10, Node.js 26, Chrome, Playwright, and `puppeteer-core`. |
| **macOS (Intel)** | Untested | Expected to work; no x86_64 hardware run performed. |
| **Linux** | Untested / Experimental | POSIX `ps`, `lsof`, `fcntl.flock`, and `O_NOFOLLOW` code paths exist, but `sysctl` memory-pressure calls are macOS-only and no Linux test run has been performed yet. |
| **Windows** | Unsupported | Relies on POSIX signals, `fcntl`, `lsof`, and `ps`. |

## Quick Start

### Install / Upgrade / Uninstall

Keep the canonical development checkout (e.g., `~/agent-procs`) separate from the installed runtime (`~/.local/share/agent-procs`).

```bash
# Install (copies distributable runtime to <prefix>/share/agent-procs & symlinks <prefix>/bin/agent-procs)
./scripts/install.sh                  # default prefix: ~/.local
./scripts/install.sh --prefix /path   # configurable install prefix

# Upgrade from checkout
git pull --ff-only && ./scripts/install.sh

# Uninstall (verifies ownership markers before removing; preserves unrelated files)
./scripts/uninstall.sh                # removes CLI symlink + runtime copy (keeps state)
./scripts/uninstall.sh --remove-state # also removes state directory
```

No shell rc files, LaunchAgents, cron jobs, or system settings are modified. `install.sh` and `uninstall.sh` fail closed if unrelated files or symlinks occupy the target paths.

### Future `pipx` / `uv tool` Packaging Note

`pyproject.toml` exposes a zero-dependency `agent-procs = "agent_procs.cli:main"` console entry point compatible with `uv tool install .` or `pipx install .` for the Python CLI. The shell installer remains the primary release path for `v0.2.0` because it also installs the JavaScript Playwright/Puppeteer adapters under `<prefix>/share/agent-procs/adapters/`.

## Cleanup Semantics & Deadline Distinctions

Because OS process trees and browser APIs differ, `agent-procs` explicitly avoids claiming absolute teardown guarantees and instead reports the strongest verified state:

| State / Mechanism | Meaning |
| :--- | :--- |
| **`verified` cleanup** | Independent supervisor confirmed `completed` ack with `remaining_count === 0` after verifying pinned owned PIDs exited. |
| **`best_effort` cleanup** | Degraded/fallback mode (no active supervisor ack), where either `browser.close()` resolved cleanly in time or Puppeteer's owned `browser.process().pid` exited after targeted `SIGTERM`/`SIGKILL`. |
| **`unresolved` cleanup** | Cleanup timed out, supervisor completion ack was missing, remaining PIDs stayed alive, or Playwright fallback lacked PID access on a hanging `browser.close()`. Emits a diagnostic stderr warning and **preserves** any temp profile that may still be in use. |
| **`Unclassified` (audit)** | Unregistered process lacking ≥ 3 corroborating orphan signals (e.g., interactive Chrome or active agent sessions). Informational only; never signaled. |
| **Supervisor-backed hard deadline** | Enforced by an independent process (`agent-procs run` or `_supervise-attached`) — survives caller hangs and abrupt owner `SIGKILL`. |
| **Fallback JS timeout timer** | In-process `setTimeout` (`unref()`'d) used when `agent-procs` is absent/degraded. Cannot fire if the Node event loop is blocked or killed with `SIGKILL`. |

Adapter launch modes:
- **`supervised`**: Supervisor completed `ready` handshake and pinned ≥ 1 browser PID (via `attach_pid` and/or lineage `discover_children`).
- **`degraded`**: Supervisor was absent, failed readiness/early-exit, or pinned 0 PIDs; adapter falls back to explicit best-effort cleanup and emits a warning.
- **`failed`**: Launch aborted before proceeding (e.g., `requireSupervisor: true` with no healthy supervisor, or launch cancelled by signal/deadline).

### CLI Usage

```bash
# Supervise any command with an isolated process group & hard deadline
agent-procs run --timeout 120 --agent cli --type command -- node ./my-script.mjs

# Long-running video capture or build job
agent-procs run --timeout 1800 --type video-capture -- node ./capture.mjs

# Read-only inspection commands (never signal processes or mutate files)
agent-procs list [--all] [--json]
agent-procs status
agent-procs audit [--min-age-mins 30]
agent-procs report --pretty
agent-procs verify-registry [--json]

# Explicit non-destructive registry maintenance (never signals live processes)
agent-procs prune --older-than-days 7 --dry-run
agent-procs prune --older-than-days 7
```

### Exit Codes

| Code | Meaning |
| ---: | :--- |
| `0` | Success (or read-only command completed cleanly) |
| `1` | `verify-registry` detected integrity issues |
| `2` | Invalid CLI arguments |
| `124` | Deadline exceeded (owned process tree terminated) |
| `125` | Owner/parent process disappeared (owned process tree terminated) |
| `127` | Command executable could not be started |
| `128+N` | Interrupted by signal `N` (e.g., `130` = `SIGINT`, `143` = `SIGTERM`) |

### Configuration Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `AGENT_PROCS_BIN` | Explicit path to `agent-procs` executable (checked first) |
| `AGENT_PROCS_HOME` | Install root containing `bin/agent-procs` and `adapters/` |
| `AGENT_PROCS_ADAPTER_DIR` | Explicit directory containing `playwright.cjs` / `puppeteer.mjs` |
| `AGENT_PROCS_STATE_DIR` | Override state directory (default: `~/.local/state/agent-procs`) |
| `AGENT_PROCS_AGENT` | Default agent attribution label (`antigravity`, `cline`, `opencode`, `codex`, `cli`, ...) |
| `AGENT_PROCS_RETAIN_DAYS` | Default retention cutoff for `prune` (default: `7`) |

Discovery order for the CLI binary in JS adapters: `AGENT_PROCS_BIN` → `AGENT_PROCS_HOME/bin/agent-procs` → `PATH` → `~/.local/bin/agent-procs` → `~/.local/share/agent-procs/bin/agent-procs`. If absent, adapters gracefully degrade to local `try/finally`, signal handlers, bounded `browser.close()`, and owned-PID fallback (Puppeteer).

## License

`agent-procs` is distributed under the **MIT + NO CLAUDE License (`MITNC-1.0`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`)**. This is a **source-available license** with a party-specific exclusion and text-and-data-mining opt-out — **not** an OSI-approved open-source license. See [LICENSE](LICENSE) for the complete terms.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/REPORT_SCHEMA.md](docs/REPORT_SCHEMA.md)
- [docs/AGENT_RESOURCE_LIFECYCLE.md](docs/AGENT_RESOURCE_LIFECYCLE.md)
- [LICENSE](LICENSE)
- [CHANGELOG.md](CHANGELOG.md)

## Running Tests

```bash
# Fast synthetic unit, security, and lifecycle reliability tests (29 tests)
python3 -m unittest discover -s tests -p 'test_agent_procs.py' -v
python3 -m unittest discover -s tests -p 'test_lifecycle_reliability.py' -v

# Opt-in real-browser integration tests (macOS + Chrome + Playwright + puppeteer-core)
AGENT_PROCS_REAL_BROWSER_TESTS=1 python3 -m unittest discover -s tests -p 'test_real_browsers.py' -v
```
