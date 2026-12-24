'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const NETWORK_MODES = ['off', 'proxy', 'open'];

function defaultPolicy() {
  return {
    name: 'agent',
    filesystem: {
      allowRead: [],
      denyRead: ['~/.ssh', '~/.aws', '~/.gnupg'],
      allowWrite: ['.'],
      denyWrite: [],
    },
    network: { mode: 'off', allowDomains: [], denyDomains: [] },
    commands: { allow: [], deny: [] },
    env: { allow: ['PATH', 'LANG', 'TERM'], set: {} },
    limits: { timeoutMs: 30000, maxOutputBytes: 1048576 },
    requireOsSandbox: false,
  };
}

function isStringArray(value) {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function validatePolicy(policy) {
  const errors = [];
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    return ['policy must be a JSON object'];
  }
  const fsSection = policy.filesystem || {};
  for (const key of ['allowRead', 'denyRead', 'allowWrite', 'denyWrite']) {
    if (fsSection[key] !== undefined && !isStringArray(fsSection[key])) {
      errors.push(`filesystem.${key} must be an array of strings`);
    }
  }
  const network = policy.network || {};
  if (network.mode !== undefined && !NETWORK_MODES.includes(network.mode)) {
    errors.push(`network.mode must be one of: ${NETWORK_MODES.join(', ')}`);
  }
  for (const key of ['allowDomains', 'denyDomains']) {
    if (network[key] !== undefined && !isStringArray(network[key])) {
      errors.push(`network.${key} must be an array of strings`);
    }
  }
  const commands = policy.commands || {};
  for (const key of ['allow', 'deny']) {
    if (commands[key] !== undefined && !isStringArray(commands[key])) {
      errors.push(`commands.${key} must be an array of strings`);
    }
  }
  const env = policy.env || {};
  if (env.allow !== undefined && !isStringArray(env.allow)) {
    errors.push('env.allow must be an array of strings');
  }
  if (env.set !== undefined && (typeof env.set !== 'object' || env.set === null || Array.isArray(env.set))) {
    errors.push('env.set must be an object of string values');
  } else if (env.set) {
    for (const [key, value] of Object.entries(env.set)) {
      if (typeof value !== 'string') errors.push(`env.set.${key} must be a string`);
    }
  }
  const limits = policy.limits || {};
  for (const key of ['timeoutMs', 'maxOutputBytes']) {
    if (limits[key] !== undefined && (!Number.isFinite(limits[key]) || limits[key] <= 0)) {
      errors.push(`limits.${key} must be a positive number`);
    }
  }
  if (policy.requireOsSandbox !== undefined && typeof policy.requireOsSandbox !== 'boolean') {
    errors.push('requireOsSandbox must be a boolean');
  }
  return errors;
}

// Fill missing sections from the defaults so the rest of the code can rely
// on every field being present. User values always win.
function normalizePolicy(policy) {
  const base = defaultPolicy();
  const input = policy || {};
  return {
    name: typeof input.name === 'string' ? input.name : base.name,
    filesystem: { ...base.filesystem, ...(input.filesystem || {}) },
    network: { ...base.network, ...(input.network || {}) },
    commands: { ...base.commands, ...(input.commands || {}) },
    env: { ...base.env, ...(input.env || {}) },
    limits: { ...base.limits, ...(input.limits || {}) },
    requireOsSandbox: Boolean(input.requireOsSandbox),
  };
}

function expandPath(value, baseDir) {
  let expanded = value;
  if (expanded === '~' || expanded.startsWith('~/')) {
    expanded = path.join(os.homedir(), expanded.slice(1));
  }
  return path.resolve(baseDir || process.cwd(), expanded);
}

function loadPolicy(file) {
  const text = fs.readFileSync(file, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`invalid JSON in ${file}: ${error.message}`);
  }
  const errors = validatePolicy(parsed);
  if (errors.length > 0) {
    throw new Error(`invalid policy in ${file}:\n  - ${errors.join('\n  - ')}`);
  }
  return { policy: normalizePolicy(parsed), dir: path.dirname(path.resolve(file)) };
}

module.exports = {
  NETWORK_MODES,
  defaultPolicy,
  validatePolicy,
  normalizePolicy,
  expandPath,
  loadPolicy,
};
