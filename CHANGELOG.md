# Changelog

All notable changes to `agent-procs` are documented here.

## 0.2.0 — 2026-12-31 (Initial Experimental Public Release)

### Release Finalization
- Applied root [LICENSE](LICENSE) (`MIT + NO CLAUDE License (MITNC-1.0)`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`, source-available, not OSI-approved open source) and PEP 639 metadata in `pyproject.toml`.
- Installed `LICENSE` alongside runtime artifacts via `scripts/install.sh` (preserving MITNC-1.0 Section 1 flow-down notice).
- Removed project-specific fallback paths and temporary profile markers so `agent-procs` and its real-browser test suite are fully vendor-neutral and portable.
- Finalized `v0.2.0` across CLI, packaging metadata, adapters, documentation, tests, and CI, incorporating all `0.2.0rc1` security hardening and `0.2.0rc2` lifecycle reliability fixes.

## 0.2.0rc2 — 2026-12-31 (Lifecycle Reliability Review)

### Handshake, Fallback & Cleanup Reliability
- Emit final `{"event":"completed","run_id":...,"remaining_count":...,"cleaned_temp_paths_count":...}` acknowledgement from `_supervise-attached` before exiting.
- Attach `error`/`exit`/`stdin.error`/`stdout.error` handlers immediately on supervisor spawn so async `ENOENT`/`ENOEXEC` errors never crash the caller.
- Buffer `ready`/`completed` events and fail fast on early supervisor exit; validate `evt.event === 'ready' && evt.run_id === runId`.
- Distinguish `supervised`, explicitly `degraded`, and `failed` modes in both Playwright and Puppeteer adapters (`requireSupervisor` fails closed before browser launch when supervision is required).
- Verify `attach_pid` and `discover_children` acknowledgements; degrade/warn if zero browser PIDs are pinned.
- Abort and tear down late-arriving browsers if a signal or deadline fires while `launch()` is still in flight.
- Return structured, idempotent cleanup reports from `close()` distinguishing `verified`, `best_effort`, and `unresolved` cleanup states.
- Never delete an owned temporary profile unless browser termination is confirmed.
- Add 10 targeted lifecycle reliability regression tests (`tests/test_lifecycle_reliability.py`, total 29 synthetic tests).
- Update documentation to distinguish verified vs. best-effort vs. unresolved cleanup and supervisor-backed hard deadlines vs. fallback JS timers.

## 0.2.0rc1 — 2026-12-31 (Hardening & Release-Readiness Candidate)

### Security & Ownership Hardening
- Run all `ps` calls with `TZ=UTC` and `LC_ALL=C` for timezone/locale-invariant PID start times.
- Require multi-field identity verification `(uid, pid, non-zombie stat, UTC lstart, comm basename)` before signaling any process.
- Removed blanket `os.killpg()` from `terminate_owned_tree()`; each owned process is individually re-verified before `SIGTERM` and `SIGKILL`.
- Eliminated standalone command-line marker and `PPID=1` matching from destructive ownership resolution; replaced with 128-bit CSPRNG run IDs and **lineage-corroborated pinning while `owner_pid` is alive**.
- Added pre-spawn `"starting"` registry write and pre-spawn signal-handler installation in `run_supervised()`.
- Added stdout `ready` / `attached` / `discovered` handshake between `_supervise-attached` and JS adapters.
- Hardened registry directory/file access with `os.lstat` symlink refusal, `O_NOFOLLOW`, UID checks, `0700`/`0600` mode enforcement, and strict `validate_run_record()` schema validation (schema v2).
- Hardened temp-path cleanup: removed wildcard prefix rules, required exact 128-bit `run_id`, required real temp parent without symlinks, and checked target with `lstat` (`S_ISDIR`, non-symlink, matching UID).
- Hardened `sanitize_command_summary()` to redact URL userinfo (`user:pass@`), secrets/JWTs, and arbitrary positional arguments.

### Portability & Usability
- Added `PATH` binary lookup, `AGENT_PROCS_HOME`, and `AGENT_PROCS_ADAPTER_DIR` support in JS adapters.
- Added `verify-registry` (read-only integrity check) and `prune` (non-destructive retention maintenance with `--dry-run`, `--older-than-days`, `--include-corrupt`).
- Added `scripts/install.sh`, `scripts/uninstall.sh`, `pyproject.toml`, `.github/workflows/ci.yml`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/REPORT_SCHEMA.md`, and draft licensing docs (replaced by root `LICENSE` in `0.2.0`).
- Expanded synthetic unit/security suite to 18 tests and added opt-in real-browser integration suite (`tests/test_real_browsers.py`).

## 0.1.0 — 2026-12-31 (Initial Local Prototype)
- Initial Python 3 stdlib CLI (`run`, `list`, `status`, `audit`, `report`) and independent attached supervisor.
- Thin Puppeteer and Playwright JS adapters.
- 12 synthetic lifecycle unit tests.
