# Report & Maintenance JSON Schema (`schema_version: 2`)

## `agent-procs report`

Guaranteed read-only (`"read_only": true`).

```json
{
  "schema_version": 2,
  "generated_at": "2026-12-31T17:15:00Z",
  "read_only": true,
  "system": {
    "total_user_processes": 325,
    "memory": {
      "pressure_level": 1,
      "pressure_label": "normal",
      "memorystatus_level_pct": 62,
      "swap_total_mb": 7168.0,
      "swap_used_mb": 6120.5,
      "swap_free_mb": 1047.5
    }
  },
  "summary": {
    "active_and_owned": 0,
    "expired_and_owned": 0,
    "potentially_orphaned": 0,
    "unclassified": 8,
    "stale_registry_entries": 0
  },
  "classifications": {
    "Active and owned": [],
    "Expired and owned": [],
    "Potentially orphaned": [],
    "Unclassified": []
  },
  "findings": [],
  "stale_registry_entries": []
}
```

### Finding Classifications
1. `Active and owned` — Registered run with verified live PID(s), within deadline, owner/supervisor alive.
2. `Expired and owned` — Registered run with verified live PID(s), past deadline, missing owner/supervisor, or still live after terminal state.
3. `Potentially orphaned` — Unregistered process with **≥ 3 corroborating signals**.
4. `Unclassified` — Informational entry (interactive browsers, active/idle agent processes, dev servers with active clients or insufficient signals).

## `agent-procs verify-registry --json`

Returns exit code `0` if `healthy: true`, `1` otherwise.

```json
{
  "schema_version": 2,
  "checked_at": "2026-12-31T17:15:00Z",
  "read_only": true,
  "state_dir_exists": true,
  "healthy": true,
  "valid_runs": 0,
  "directory_issues": [],
  "file_issues": [],
  "stray_tmp_files": []
}
```

## `agent-procs prune --json`

Never signals processes. Refuses to delete entries whose verified PID or pinned child is still live.

```json
{
  "dry_run": true,
  "older_than_days": 7.0,
  "pruned_runs": [],
  "pruned_corrupt": [],
  "pruned_locks": [],
  "skipped_live": [],
  "skipped_recent": []
}
```
