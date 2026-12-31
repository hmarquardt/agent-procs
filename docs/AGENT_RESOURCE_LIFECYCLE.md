# Reusable Agent Process & Resource Lifecycle Instructions

Drop this section into global agent rules or any project's `AGENTS.md` (preserving all existing instructions).

```markdown
## Process & Resource Lifecycle Hygiene

- **Supervise automation and browser runs:** Launch headless browsers, automation scripts, and temporary servers through `agent-procs run --timeout <seconds> -- <command>` or the thin JS adapters (`~/.local/share/agent-procs/adapters/puppeteer.mjs` for Puppeteer, `~/.local/share/agent-procs/adapters/playwright.cjs` / `.mjs` for Playwright). Choose deadlines appropriate to the workload (e.g., `120`s for smoke checks, `600`–`1800`s for full video captures).
- **Exception- and signal-safe cleanup:** Every script launching a browser, context, or local server must wrap work in `try / finally`, handle `SIGINT`/`SIGTERM`, and bound `browser.close()` so a hanging browser cannot be silently abandoned. Never assume Playwright's `Browser` exposes `browser.process()`.
- **Dev servers and build workers:** Track PIDs and listening ports for `wrangler dev`, `workerd`, `esbuild`, `astro preview`, `vite`, and similar servers. Stop them before completing the task or leaving a git worktree — never leave detached servers running after verification finishes.
- **Temporary profiles and artifacts:** Use run-scoped temp profiles inside `/tmp` (e.g., `agent-procs-<tool>-<runId>`). Remove temp profiles only after the owning browser has exited. Never reuse or delete interactive user Chrome profiles.
- **Inspect cleanup state & handle degraded mode:** Check whether adapters ran `supervised` vs. `degraded`, and treat `unresolved` cleanup warnings as real follow-ups — never assume a bounded `Promise.race` around `browser.close()` terminated the browser, and never delete a temp profile that may still be in use.
- **Final teardown verification:** Before ending any task that launched browsers, automation, dev servers, or build workers, run `agent-procs audit` (read-only) and verify zero task-owned child processes or listening ports remain.
- **Safe cleanup rules:** Never use `pkill`, `killall`, or broad process-name matching. Never automatically kill processes merely reported by `agent-procs audit` without verifying ownership and obtaining user approval. Never expose credentials, environment variables, cookies, or sensitive command-line arguments in logs or reports.
```
