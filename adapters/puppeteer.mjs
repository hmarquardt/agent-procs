// Thin Puppeteer / puppeteer-core adapter backed by `agent-procs` (v0.2.0).
// Explicitly uses Puppeteer's `browser.process()?.pid` API AND lineage-corroborated pinning.
// Distinguishes `supervised`, `degraded`, and `failed` modes; never deletes a profile
// unless browser termination is confirmed.
import {
  generateRunId,
  createOwnedTempProfile,
  safeRemoveTempDir,
  sleep,
  closeHttpServerBounded,
  startAttachedSupervisor,
  installSignalHandlers,
} from './supervisor-client.mjs';

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function fallbackTerminateBrowserPid(browser, graceMs = 3000) {
  const proc = typeof browser?.process === 'function' ? browser.process() : null;
  const pid = proc?.pid;
  if (!Number.isInteger(pid) || pid <= 1) {
    return { attempted: false, confirmed: false, reason: 'no_browser_pid' };
  }
  if (!isPidAlive(pid)) {
    return { attempted: false, confirmed: true, reason: 'already_exited' };
  }
  try { process.kill(pid, 'SIGTERM'); } catch {}
  const deadline = Date.now() + graceMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) return { attempted: true, confirmed: true, reason: 'sigterm_exited' };
    await sleep(100);
  }
  if (isPidAlive(pid)) {
    try { process.kill(pid, 'SIGKILL'); } catch {}
    const reap = Date.now() + 1500;
    while (Date.now() < reap) {
      if (!isPidAlive(pid)) return { attempted: true, confirmed: true, reason: 'sigkill_exited' };
      await sleep(50);
    }
  }
  return { attempted: true, confirmed: !isPidAlive(pid), reason: isPidAlive(pid) ? 'pid_still_alive' : 'exited' };
}

export async function launchManagedPuppeteer(puppeteer, opts = {}) {
  const {
    launchOptions = {},
    tag = 'puppeteer',
    project = process.cwd(),
    agent = process.env.AGENT_PROCS_AGENT,
    timeoutSeconds = 300,
    closeTimeoutMs = 5000,
    readyTimeoutMs = 3000,
    completeWaitMs,
    graceSeconds = 4,
    ownProfile = true,
    userDataDir,
    requireSupervisor = false,
    warnOnDegraded = true,
    summary = 'puppeteer-browser',
  } = opts;

  const runId = generateRunId(tag);
  const marker = `--agent-procs-run-id=${runId}`;
  const args = Array.isArray(launchOptions.args) ? [...launchOptions.args] : [];
  if (!args.includes(marker)) args.push(marker);

  const supervision = {
    mode: 'supervised',
    degradedReason: null,
    ready: false,
    attachedPids: [],
    pinnedCount: 0,
    warnings: [],
  };

  let activeSupervisor = startAttachedSupervisor({
    runId,
    resourceType: 'browser:puppeteer',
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

  const ownedProfileDir = userDataDir
    ? (ownProfile ? userDataDir : null)
    : (ownProfile ? createOwnedTempProfile(tag, runId) : null);
  const resolvedProfile = userDataDir || ownedProfileDir || null;

  if (activeSupervisor && ownedProfileDir) {
    activeSupervisor.addTempPath(ownedProfileDir);
  }

  const finalLaunchOpts = {
    ...launchOptions,
    args,
    ...(resolvedProfile ? { userDataDir: resolvedProfile } : {}),
  };

  let browser;
  const servers = new Set();
  let cleanupPromise = null;
  let lastResult = null;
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

      let browserClosed = !browser;
      let browserTerminationConfirmed = !browser;
      if (browser) {
        let closedInTime = false;
        let raceTimer;
        const closeTask = Promise.resolve()
          .then(() => browser.close())
          .then(() => { closedInTime = true; })
          .catch(() => {});
        const timeoutTask = new Promise((r) => { raceTimer = setTimeout(r, closeTimeoutMs); });
        await Promise.race([closeTask, timeoutTask]);
        clearTimeout(raceTimer);
        browserClosed = closedInTime;

        if (closedInTime) {
          browserTerminationConfirmed = true;
        } else if (!activeSupervisor) {
          const fb = await fallbackTerminateBrowserPid(browser, graceSeconds * 1000);
          browserTerminationConfirmed = fb.confirmed;
          if (!fb.confirmed) {
            unresolvedReasons.push(`browser_close_timeout:${fb.reason}`);
          }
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
          // Only trust close() directly if browser closed cleanly; never assume dead if hung.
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

      lastResult = {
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
      return lastResult;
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
    browser = await puppeteer.launch(finalLaunchOpts);
    launchCompleted = true;

    if (cancelled) {
      await cleanup(deadlineExpired ? 124 : 130, cancelReason || 'cancelled_during_launch');
      throw new Error(`Managed browser launch aborted: ${cancelReason}`);
    }

    const bproc = typeof browser?.process === 'function' ? browser.process() : null;
    if (activeSupervisor) {
      if (bproc?.pid) {
        const att = await activeSupervisor.attachPid(bproc.pid, 'browser', 'puppeteer-chrome');
        if (att.ok) {
          supervision.attachedPids.push(bproc.pid);
        } else {
          supervision.warnings.push(`attach_pid failed (${att.reason}).`);
        }
      }
      const disc = await activeSupervisor.discoverChildren(2500);
      if (disc.ok) {
        supervision.pinnedCount = disc.pinnedCount;
      } else {
        supervision.warnings.push(`discover_children failed (${disc.reason}).`);
      }
      if (supervision.attachedPids.length === 0 && supervision.pinnedCount === 0) {
        supervision.mode = 'degraded';
        supervision.degradedReason = supervision.degradedReason || 'no_browser_pids_pinned';
        supervision.warnings.push('No browser PIDs could be attached or lineage-pinned.');
        if (requireSupervisor) {
          await cleanup(1, 'pin_failed');
          supervision.mode = 'failed';
          throw new Error('agent-procs failed to attach or pin Puppeteer browser PID');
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
    browser,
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

export async function withManagedPuppeteer(puppeteer, opts, fn) {
  const handle = await launchManagedPuppeteer(puppeteer, opts);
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
