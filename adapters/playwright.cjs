// Thin Playwright adapter (CommonJS) backed by `agent-procs` (v0.2.0).
// Does NOT assume `browser.process()` exists (Playwright does not expose ChildProcess).
// Uses 128-bit `--agent-procs-run-id=<runId>` marker + lineage-corroborated pinning.
// Distinguishes `supervised`, `degraded`, and `failed` modes; never deletes a profile
// unless browser termination is confirmed.
'use strict';

const {
  generateRunId,
  createOwnedTempProfile,
  safeRemoveTempDir,
  closeHttpServerBounded,
  startAttachedSupervisor,
  installSignalHandlers,
} = require('./supervisor-client.cjs');

async function launchManagedPlaywright(browserType, opts = {}) {
  const {
    launchOptions = {},
    persistent = false,
    userDataDir,
    ownProfile = true,
    tag = 'playwright',
    project = process.cwd(),
    agent = process.env.AGENT_PROCS_AGENT,
    timeoutSeconds = 300,
    closeTimeoutMs = 5000,
    readyTimeoutMs = 3000,
    completeWaitMs,
    graceSeconds = 4,
    requireSupervisor = false,
    warnOnDegraded = true,
    summary = 'playwright-browser',
  } = opts;

  const runId = generateRunId(tag);
  const marker = `--agent-procs-run-id=${runId}`;
  const args = Array.isArray(launchOptions.args) ? [...launchOptions.args] : [];
  if (!args.includes(marker)) args.push(marker);

  const supervision = {
    mode: 'supervised',
    degradedReason: null,
    ready: false,
    pinnedCount: 0,
    warnings: [],
  };

  let activeSupervisor = startAttachedSupervisor({
    runId,
    resourceType: 'browser:playwright',
    project,
    agent,
    timeoutSeconds,
    graceSeconds,
    summary,
  });

  if (!activeSupervisor) {
    supervision.mode = 'degraded';
    supervision.degradedReason = 'cli_not_found';
    supervision.warnings.push('agent-procs CLI not found; running in degraded fallback mode.');
  } else {
    const readyRes = await activeSupervisor.waitReady(readyTimeoutMs);
    if (!readyRes.ok) {
      activeSupervisor.dispose();
      activeSupervisor = null;
      supervision.mode = 'degraded';
      supervision.degradedReason = readyRes.reason;
      supervision.warnings.push(`Supervisor failed readiness handshake (${readyRes.reason}).`);
    } else {
      supervision.ready = true;
    }
  }

  if (supervision.mode !== 'supervised') {
    if (requireSupervisor) {
      supervision.mode = 'failed';
      throw new Error(`agent-procs supervisor failed to become ready: ${supervision.degradedReason}`);
    }
    if (warnOnDegraded) {
      process.stderr.write(`[agent-procs:${tag}] DEGRADED mode (${supervision.degradedReason})\n`);
    }
  }

  const ownedProfileDir = persistent
    ? (userDataDir ? (ownProfile ? userDataDir : null) : createOwnedTempProfile(tag, runId))
    : null;
  const resolvedProfile = userDataDir || ownedProfileDir || null;

  if (activeSupervisor && ownedProfileDir) {
    activeSupervisor.addTempPath(ownedProfileDir);
  }

  let browserOrContext;
  const servers = new Set();
  let cleanupPromise = null;
  let cancelled = false;
  let cancelReason = null;
  let deadlineExpired = false;
  let launchCompleted = false;
  let removeSigHandlers = () => {};

  const waitMs = completeWaitMs ?? (graceSeconds + 3) * 1000;

  const timer = timeoutSeconds > 0
    ? setTimeout(() => {
        deadlineExpired = true;
        cancelled = true;
        cancelReason = cancelReason || 'deadline_exceeded';
        process.exitCode = 124;
        if (launchCompleted) {
          cleanup(124, 'deadline_exceeded');
        }
      }, timeoutSeconds * 1000)
    : null;
  if (timer && timer.unref) timer.unref();

  const cleanup = (exitCode = 0, reason = 'normal') => {
    if (reason === 'deadline_exceeded') deadlineExpired = true;
    if (cleanupPromise) return cleanupPromise;
    cleanupPromise = (async () => {
      if (timer) clearTimeout(timer);
      removeSigHandlers();

      const unresolvedReasons = [];
      let serversClosed = true;
      for (const srv of servers) {
        const ok = await closeHttpServerBounded(srv, 2000);
        if (!ok) {
          serversClosed = false;
          unresolvedReasons.push('server_close_timeout');
        }
      }

      let browserClosed = !browserOrContext;
      let browserTerminationConfirmed = !browserOrContext;
      if (browserOrContext) {
        let closedInTime = false;
        let raceTimer;
        const closeTask = Promise.resolve()
          .then(() => browserOrContext.close())
          .then(() => { closedInTime = true; })
          .catch(() => {});
        const timeoutTask = new Promise((r) => { raceTimer = setTimeout(r, closeTimeoutMs); });
        await Promise.race([closeTask, timeoutTask]);
        clearTimeout(raceTimer);
        browserClosed = closedInTime;
        browserTerminationConfirmed = closedInTime;
        if (!closedInTime && !activeSupervisor) {
          unresolvedReasons.push('browser_close_timeout_no_pid_access');
        }
      }

      let supervisorAck = null;
      let profileRemoved = false;
      if (activeSupervisor) {
        supervisorAck = await activeSupervisor.complete(exitCode, waitMs);
        if (supervisorAck.ok) {
          browserTerminationConfirmed = true;
          profileRemoved = ownedProfileDir ? supervisorAck.cleanedTempPathsCount > 0 : false;
        } else {
          browserTerminationConfirmed = browserClosed;
          unresolvedReasons.push(
            supervisorAck.ack
              ? `supervisor_remaining_pids:${supervisorAck.remainingCount}`
              : 'supervisor_completion_ack_missing'
          );
        }
      }

      // NEVER delete an owned temp profile unless browser termination is confirmed.
      if (ownedProfileDir && !profileRemoved && browserTerminationConfirmed) {
        profileRemoved = safeRemoveTempDir(ownedProfileDir, runId);
      } else if (ownedProfileDir && !profileRemoved && !browserTerminationConfirmed) {
        unresolvedReasons.push('profile_preserved_termination_unconfirmed');
      }

      let cleanupState;
      if (unresolvedReasons.length > 0) {
        cleanupState = 'unresolved';
      } else if (supervision.mode === 'supervised' && supervisorAck?.ok) {
        cleanupState = 'verified';
      } else {
        cleanupState = 'best_effort';
      }

      const ok = cleanupState !== 'unresolved';
      if (!ok) {
        process.stderr.write(
          `[agent-procs:${tag}] UNRESOLVED cleanup (${unresolvedReasons.join(', ')})`
          + (ownedProfileDir && !profileRemoved ? `; preserved profile ${ownedProfileDir}` : '')
          + '\n'
        );
      }

      return {
        ok,
        mode: supervision.mode,
        cleanupState,
        deadlineExpired,
        browserClosed,
        browserTerminationConfirmed,
        serversClosed,
        profileRemoved,
        profileDir: ownedProfileDir,
        supervisorAck,
        unresolvedReasons,
      };
    })();
    return cleanupPromise;
  };

  removeSigHandlers = installSignalHandlers(async (code, sig) => {
    cancelled = true;
    cancelReason = cancelReason || `signal_${sig}`;
    if (launchCompleted) {
      await cleanup(code, cancelReason);
    } else if (activeSupervisor) {
      await activeSupervisor.complete(code, waitMs);
    }
  });

  try {
    const finalOpts = { ...launchOptions, args };
    if (persistent) {
      browserOrContext = await browserType.launchPersistentContext(resolvedProfile, finalOpts);
    } else {
      browserOrContext = await browserType.launch(finalOpts);
    }
    launchCompleted = true;

    if (cancelled) {
      await cleanup(deadlineExpired ? 124 : 130, cancelReason || 'cancelled_during_launch');
      throw new Error(`Managed browser launch aborted: ${cancelReason}`);
    }

    if (activeSupervisor) {
      const disc = await activeSupervisor.discoverChildren(2500);
      if (disc.ok) {
        supervision.pinnedCount = disc.pinnedCount;
      } else {
        supervision.warnings.push(`discover_children failed (${disc.reason}).`);
      }
      if (supervision.pinnedCount === 0) {
        supervision.mode = 'degraded';
        supervision.degradedReason = supervision.degradedReason || 'no_browser_pids_pinned';
        supervision.warnings.push('No browser PIDs could be lineage-pinned by supervisor.');
        if (requireSupervisor) {
          await cleanup(1, 'pin_failed');
          supervision.mode = 'failed';
          throw new Error('agent-procs failed to lineage-pin any Playwright browser PID');
        }
        if (warnOnDegraded) {
          process.stderr.write(`[agent-procs:${tag}] DEGRADED mode (${supervision.degradedReason})\n`);
        }
      }
    }
  } catch (err) {
    launchCompleted = true;
    await cleanup(deadlineExpired ? 124 : 1, 'launch_error');
    throw err;
  }

  return {
    browser: persistent ? null : browserOrContext,
    context: persistent ? browserOrContext : null,
    target: browserOrContext,
    runId,
    mode: supervision.mode,
    supervision,
    profileDir: resolvedProfile,
    supervisorPid: activeSupervisor?.pid || null,
    trackServer(srv) {
      if (srv) {
        servers.add(srv);
        try {
          const addr = srv.address?.();
          if (activeSupervisor && addr && typeof addr === 'object' && addr.port) {
            activeSupervisor.addPort(addr.port);
          }
        } catch {}
      }
      return srv;
    },
    close: (exitCode = 0) => cleanup(exitCode, 'explicit_close'),
  };
}

async function withManagedPlaywright(browserType, opts, fn) {
  const handle = await launchManagedPlaywright(browserType, opts);
  let exitCode = 0;
  try {
    return await fn(handle);
  } catch (err) {
    exitCode = 1;
    throw err;
  } finally {
    await handle.close(exitCode);
  }
}

module.exports = { launchManagedPlaywright, withManagedPlaywright };
