'use strict';

const path = require('node:path');
const { expandPath } = require('./policy');

// True when `target` is `root` itself or lives underneath it.
function isInside(target, root) {
  if (target === root) return true;
  const relative = path.relative(root, target);
  return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative);
}

function matchingRoots(target, roots, baseDir) {
  return roots
    .map((root) => expandPath(root, baseDir))
    .filter((root) => isInside(target, root))
    .sort((a, b) => b.length - a.length);
}

// Read rules are deny-then-allow: reads are permitted unless a denyRead root
// covers the path, and an allowRead root re-opens part of a denied tree.
// When both cover the path, the more specific (longer) root wins, so a
// denyRead entry nested inside an allowRead entry still blocks.
function evaluateRead(policy, target, baseDir) {
  const resolved = expandPath(target, baseDir);
  const denied = matchingRoots(resolved, policy.filesystem.denyRead, baseDir);
  const allowed = matchingRoots(resolved, policy.filesystem.allowRead, baseDir);
  if (denied.length === 0) {
    return { allowed: true, path: resolved, reason: 'no denyRead rule covers this path' };
  }
  if (allowed.length > 0 && allowed[0].length > denied[0].length) {
    return { allowed: true, path: resolved, reason: `allowRead ${allowed[0]} is more specific than denyRead ${denied[0]}` };
  }
  return { allowed: false, path: resolved, reason: `covered by denyRead ${denied[0]}` };
}

// Write rules are allow-only: writes are denied unless an allowWrite root
// covers the path, and denyWrite always wins over allowWrite.
function evaluateWrite(policy, target, baseDir) {
  const resolved = expandPath(target, baseDir);
  const denied = matchingRoots(resolved, policy.filesystem.denyWrite, baseDir);
  if (denied.length > 0) {
    return { allowed: false, path: resolved, reason: `covered by denyWrite ${denied[0]}` };
  }
  const allowed = matchingRoots(resolved, policy.filesystem.allowWrite, baseDir);
  if (allowed.length > 0) {
    return { allowed: true, path: resolved, reason: `covered by allowWrite ${allowed[0]}` };
  }
  return { allowed: false, path: resolved, reason: 'no allowWrite rule covers this path' };
}

function domainMatches(host, pattern) {
  const normalizedHost = String(host).toLowerCase();
  const normalizedPattern = String(pattern).toLowerCase();
  if (normalizedPattern.startsWith('*.')) {
    const suffix = normalizedPattern.slice(1); // ".example.com"
    return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
  }
  return normalizedHost === normalizedPattern;
}

// In proxy mode the allowlist decides and denyDomains always wins. Mode
// "off" blocks everything; mode "open" permits everything not denied.
function evaluateDomain(policy, host) {
  const { mode, allowDomains, denyDomains } = policy.network;
  if (denyDomains.some((pattern) => domainMatches(host, pattern))) {
    return { allowed: false, host, reason: 'matched denyDomains' };
  }
  if (mode === 'off') {
    return { allowed: false, host, reason: 'network mode is off' };
  }
  if (mode === 'open') {
    return { allowed: true, host, reason: 'network mode is open' };
  }
  if (allowDomains.some((pattern) => domainMatches(host, pattern))) {
    return { allowed: true, host, reason: 'matched allowDomains' };
  }
  return { allowed: false, host, reason: 'not in allowDomains' };
}

// A command rule is "name" or "name arg-prefix...". The name matches the
// basename of argv[0]; argument tokens must match as a prefix, and a token
// ending in "*" matches any argument with that prefix.
function commandRuleMatches(rule, argv) {
  const tokens = rule.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0 || argv.length === 0) return false;
  if (path.basename(argv[0]) !== tokens[0]) return false;
  for (let i = 1; i < tokens.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) return false;
    if (tokens[i].endsWith('*')) {
      if (!arg.startsWith(tokens[i].slice(0, -1))) return false;
    } else if (arg !== tokens[i]) {
      return false;
    }
  }
  return true;
}

function evaluateCommand(policy, argv) {
  const { allow, deny } = policy.commands;
  const deniedBy = deny.find((rule) => commandRuleMatches(rule, argv));
  if (deniedBy) {
    return { allowed: false, argv, reason: `matched deny rule "${deniedBy}"` };
  }
  if (allow.length === 0) {
    return { allowed: true, argv, reason: 'commands.allow is empty (any non-denied command)' };
  }
  const allowedBy = allow.find((rule) => commandRuleMatches(rule, argv));
  if (allowedBy) {
    return { allowed: true, argv, reason: `matched allow rule "${allowedBy}"` };
  }
  return { allowed: false, argv, reason: 'no allow rule matched' };
}

module.exports = {
  isInside,
  evaluateRead,
  evaluateWrite,
  domainMatches,
  evaluateDomain,
  commandRuleMatches,
  evaluateCommand,
};
