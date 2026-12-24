'use strict';

const fs = require('node:fs');
const { spawn } = require('node:child_process');
const { expandPath } = require('./policy');
const { evaluateCommand, evaluateRead, evaluateWrite } = require('./evaluate');
const { doctor, bubblewrapArgs, seatbeltProfile } = require('./backends');
const { startProxy } = require('./proxy');
const { appendAudit } = require('./audit');

function scrubbedEnv(policy, extra) {
  const env = {};
  for (const key of policy.env.allow) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  Object.assign(env, policy.env.set, extra || {});
  return env;
}

// Run argv under the policy. The command is checked before anything starts,
// the environment is scrubbed to the allowlist, output is capped, the whole
// process group is killed on timeout, and every run can be audit-logged.
// Returns { exitCode, signal, stdout, stderr, truncated, timedOut, backend,
// durationMs }. Throws when the policy itself refuses the run.
async function runCommand(policy, argv, options = {}) {
  const baseDir = options.baseDir || process.cwd();
  const cwd = expandPath(options.cwd || '.', baseDir);
  if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) {
    throw new Error(`working directory does not exist: ${cwd}`);
  }
  const commandDecision = evaluateCommand(policy, argv);
  if (!commandDecision.allowed) {
    throw new Error(`command refused: ${commandDecision.reason}`);
  }
  const cwdRead = evaluateRead(policy, cwd, baseDir);
  if (!cwdRead.allowed) {
    throw new Error(`working directory refused: ${cwdRead.reason}`);
  }

  const report = options.doctorReport || doctor();
  const backend = options.backend || report.backend;
  if (policy.requireOsSandbox && backend === 'policy') {
    throw new Error('policy requires an OS sandbox, but no bubblewrap/sandbox-exec backend is available');
  }
  if (
    policy.network.mode === 'off'
    && backend === 'bubblewrap'
    && report.bubblewrap
    && report.bubblewrap.networkIsolation === false
    && !options.allowDegradedNetwork
  ) {
    throw new Error('network mode is off, but bubblewrap network isolation is unavailable on this host (pass allowDegradedNetwork to run anyway)');
  }

  let proxy = null;
  const proxyDecisions = [];
  const extraEnv = {};
  if (policy.network.mode === 'proxy') {
    proxy = await startProxy(policy, (decision) => proxyDecisions.push(decision));
    extraEnv.HTTP_PROXY = proxy.url;
    extraEnv.HTTPS_PROXY = proxy.url;
    extraEnv.http_proxy = proxy.url;
    extraEnv.https_proxy = proxy.url;
    extraEnv.NO_PROXY = '';
    extraEnv.no_proxy = '';
  }
  if (!policy.env.allow.includes('HOME') && policy.env.set.HOME === undefined) {
    extraEnv.HOME = cwd;
  }

  let command = argv[0];
  let args = argv.slice(1);
  if (backend === 'bubblewrap') {
    command = report.bubblewrap.binary || 'bwrap';
    args = bubblewrapArgs(policy, argv, {
      baseDir,
      cwd,
      networkIsolation: !report.bubblewrap || report.bubblewrap.networkIsolation !== false,
    });
  } else if (backend === 'seatbelt') {
    command = report.seatbelt.binary || 'sandbox-exec';
    args = ['-p', seatbeltProfile(policy, baseDir), ...argv];
  }

  const timeoutMs = options.timeoutMs || policy.limits.timeoutMs;
  const maxOutputBytes = options.maxOutputBytes || policy.limits.maxOutputBytes;
  const startedAt = Date.now();

  try {
    const result = await new Promise((resolve, reject) => {
      const child = spawn(command, args, {
        cwd,
        env: scrubbedEnv(policy, extraEnv),
        shell: false,
        detached: process.platform !== 'win32',
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = Buffer.alloc(0);
      let stderr = Buffer.alloc(0);
      let truncated = false;
      let timedOut = false;

      const collect = (current, chunk) => {
        if (current.length >= maxOutputBytes) {
          truncated = true;
          return current;
        }
        const next = Buffer.concat([current, chunk]);
        if (next.length > maxOutputBytes) {
          truncated = true;
          return next.subarray(0, maxOutputBytes);
        }
        return next;
      };
      child.stdout.on('data', (chunk) => { stdout = collect(stdout, chunk); });
      child.stderr.on('data', (chunk) => { stderr = collect(stderr, chunk); });

      const killGroup = (signal) => {
        try {
          if (process.platform !== 'win32' && child.pid) process.kill(-child.pid, signal);
          else child.kill(signal);
        } catch { /* already gone */ }
      };
      const timer = setTimeout(() => {
        timedOut = true;
        killGroup('SIGTERM');
        setTimeout(() => killGroup('SIGKILL'), 1000).unref();
      }, timeoutMs);

      child.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      child.on('close', (exitCode, signal) => {
        clearTimeout(timer);
        resolve({
          exitCode,
          signal,
          stdout: stdout.toString('utf8'),
          stderr: stderr.toString('utf8'),
          truncated,
          timedOut,
        });
      });
      if (options.stdin) child.stdin.end(options.stdin);
      else child.stdin.end();
    });

    const finished = {
      ...result,
      backend,
      osEnforced: backend !== 'policy',
      cwd,
      durationMs: Date.now() - startedAt,
      proxyDecisions,
    };
    if (options.auditFile) {
      appendAudit(options.auditFile, {
        policy: policy.name,
        argv,
        backend,
        exitCode: finished.exitCode,
        signal: finished.signal,
        timedOut: finished.timedOut,
        truncated: finished.truncated,
        durationMs: finished.durationMs,
      });
    }
    return finished;
  } finally {
    if (proxy) await new Promise((resolve) => proxy.server.close(resolve));
  }
}

module.exports = { runCommand, scrubbedEnv, evaluateWrite };
