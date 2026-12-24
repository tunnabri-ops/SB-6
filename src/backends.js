'use strict';

const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { expandPath } = require('./policy');
const { isInside } = require('./evaluate');

function commandExists(name) {
  const result = spawnSync('which', [name], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}

// Probe bubblewrap with a real throwaway sandbox instead of trusting that
// the binary merely exists: user namespaces are disabled on some hosts.
function probeBubblewrap() {
  const binary = commandExists('bwrap');
  if (!binary) return { available: false, reason: 'bwrap not found on PATH' };
  const base = ['--unshare-user-try', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc'];
  const fsProbe = spawnSync(binary, [...base, '--', '/bin/true'], { encoding: 'utf8', timeout: 10000 });
  if (fsProbe.status !== 0) {
    return { available: false, binary, reason: `bwrap probe failed: ${(fsProbe.stderr || '').trim()}` };
  }
  const netProbe = spawnSync(binary, [...base, '--unshare-net', '--', '/bin/true'], { encoding: 'utf8', timeout: 10000 });
  return {
    available: true,
    binary,
    networkIsolation: netProbe.status === 0,
    reason: netProbe.status === 0 ? 'filesystem and network isolation available' : 'filesystem isolation available, network namespace unavailable',
  };
}

function probeSeatbelt() {
  if (process.platform !== 'darwin') return { available: false, reason: 'sandbox-exec is macOS only' };
  const binary = commandExists('sandbox-exec');
  if (!binary) return { available: false, reason: 'sandbox-exec not found on PATH' };
  return { available: true, binary, networkIsolation: true, reason: 'sandbox-exec available' };
}

function doctor() {
  const bubblewrap = process.platform === 'linux' ? probeBubblewrap() : { available: false, reason: 'bubblewrap backend is Linux only' };
  const seatbelt = probeSeatbelt();
  let backend = 'policy';
  if (bubblewrap.available) backend = 'bubblewrap';
  else if (seatbelt.available) backend = 'seatbelt';
  return {
    platform: process.platform,
    backend,
    osEnforced: backend !== 'policy',
    bubblewrap,
    seatbelt,
    note: backend === 'policy'
      ? 'No OS sandbox backend found. Commands run with policy checks, a scrubbed environment and limits only; filesystem and network rules are NOT enforced against the child process.'
      : `Commands run under the ${backend} backend.`,
  };
}

function existingDirs(roots, baseDir) {
  return roots
    .map((root) => expandPath(root, baseDir))
    .filter((root) => {
      try { return fs.statSync(root).isDirectory(); } catch { return false; }
    });
}

function existingPaths(roots, baseDir) {
  return roots
    .map((root) => expandPath(root, baseDir))
    .filter((root) => fs.existsSync(root));
}

// Build the bubblewrap argument list. The whole filesystem starts read-only;
// allowWrite roots are bind-mounted writable on top, denyRead/denyWrite
// roots are hidden or re-mounted read-only after that, and allowRead roots
// nested inside a denied tree are bound back read-only last.
function bubblewrapArgs(policy, argv, options) {
  const { baseDir, cwd, networkIsolation } = options;
  const args = [
    '--unshare-user-try',
    '--die-with-parent',
    '--ro-bind', '/', '/',
    '--dev', '/dev',
    '--proc', '/proc',
    '--tmpfs', '/tmp',
  ];
  const allowWrite = existingDirs(policy.filesystem.allowWrite, baseDir);
  for (const dir of allowWrite) args.push('--bind', dir, dir);

  const deniedRoots = [
    ...existingPaths(policy.filesystem.denyRead, baseDir),
    ...existingPaths(policy.filesystem.denyWrite, baseDir),
  ];
  for (const target of deniedRoots) {
    let isDirectory = false;
    try { isDirectory = fs.statSync(target).isDirectory(); } catch { /* handled below */ }
    if (isDirectory) args.push('--tmpfs', target);
    else args.push('--ro-bind', '/dev/null', target);
  }
  for (const dir of existingDirs(policy.filesystem.allowRead, baseDir)) {
    if (deniedRoots.some((root) => isInside(dir, root))) {
      args.push('--ro-bind', dir, dir);
    }
  }
  if (policy.network.mode === 'off' && networkIsolation) args.push('--unshare-net');
  args.push('--chdir', cwd, '--', ...argv);
  return args;
}

function seatbeltProfile(policy, baseDir) {
  const lines = [
    '(version 1)',
    '(deny default)',
    '(allow process*)',
    '(allow sysctl-read)',
    '(allow mach-lookup)',
    '(allow file-read*)',
  ];
  for (const root of policy.filesystem.denyRead) {
    lines.push(`(deny file-read* (subpath "${expandPath(root, baseDir)}"))`);
  }
  for (const root of policy.filesystem.allowRead) {
    lines.push(`(allow file-read* (subpath "${expandPath(root, baseDir)}"))`);
  }
  for (const root of policy.filesystem.allowWrite) {
    lines.push(`(allow file-write* (subpath "${expandPath(root, baseDir)}"))`);
  }
  for (const root of policy.filesystem.denyWrite) {
    lines.push(`(deny file-write* (subpath "${expandPath(root, baseDir)}"))`);
  }
  if (policy.network.mode === 'open') lines.push('(allow network*)');
  else if (policy.network.mode === 'proxy') lines.push('(allow network-outbound (remote ip "localhost:*"))');
  return lines.join('\n');
}

module.exports = { doctor, bubblewrapArgs, seatbeltProfile, probeBubblewrap, probeSeatbelt };
