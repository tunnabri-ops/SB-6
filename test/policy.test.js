'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const { defaultPolicy, validatePolicy, normalizePolicy, expandPath } = require('../src/policy');
const {
  evaluateRead, evaluateWrite, evaluateDomain, evaluateCommand, domainMatches,
} = require('../src/evaluate');

const base = '/work/project';

function policy(overrides = {}) {
  return normalizePolicy({
    filesystem: { allowRead: [], denyRead: [], allowWrite: [], denyWrite: [] },
    network: { mode: 'off', allowDomains: [], denyDomains: [] },
    commands: { allow: [], deny: [] },
    ...overrides,
  });
}

test('default policy is valid', () => {
  assert.deepEqual(validatePolicy(defaultPolicy()), []);
});

test('validatePolicy reports bad shapes', () => {
  const errors = validatePolicy({
    filesystem: { allowWrite: 'yes' },
    network: { mode: 'sometimes' },
    limits: { timeoutMs: -1 },
  });
  assert.equal(errors.length, 3);
});

test('expandPath resolves ~ and relative paths', () => {
  assert.equal(expandPath('~/x', base), path.join(os.homedir(), 'x'));
  assert.equal(expandPath('src', base), '/work/project/src');
});

test('reads are allowed unless denyRead covers them', () => {
  const p = policy({ filesystem: { allowRead: [], denyRead: ['/work/secret'], allowWrite: [], denyWrite: [] } });
  assert.equal(evaluateRead(p, '/work/project/a.txt', base).allowed, true);
  assert.equal(evaluateRead(p, '/work/secret/key', base).allowed, false);
});

test('a more specific allowRead re-opens part of a denied tree', () => {
  const p = policy({
    filesystem: {
      allowRead: ['/work/secret/public'], denyRead: ['/work/secret'], allowWrite: [], denyWrite: [],
    },
  });
  assert.equal(evaluateRead(p, '/work/secret/public/readme', base).allowed, true);
  assert.equal(evaluateRead(p, '/work/secret/private', base).allowed, false);
});

test('a more specific denyRead still blocks inside allowRead', () => {
  const p = policy({
    filesystem: {
      allowRead: ['/work'], denyRead: ['/work/secret'], allowWrite: [], denyWrite: [],
    },
  });
  assert.equal(evaluateRead(p, '/work/secret/key', base).allowed, false);
  assert.equal(evaluateRead(p, '/work/project/a.txt', base).allowed, true);
});

test('writes are allow-only and denyWrite wins', () => {
  const p = policy({
    filesystem: {
      allowRead: [], denyRead: [], allowWrite: ['/work/project'], denyWrite: ['/work/project/.git'],
    },
  });
  assert.equal(evaluateWrite(p, '/work/project/src/a.js', base).allowed, true);
  assert.equal(evaluateWrite(p, '/work/project/.git/config', base).allowed, false);
  assert.equal(evaluateWrite(p, '/etc/passwd', base).allowed, false);
});

test('sibling prefixes are not treated as inside', () => {
  const p = policy({
    filesystem: { allowRead: [], denyRead: [], allowWrite: ['/work/project'], denyWrite: [] },
  });
  assert.equal(evaluateWrite(p, '/work/project-evil/a.js', base).allowed, false);
});

test('domain matching supports exact and wildcard, deny wins', () => {
  assert.equal(domainMatches('api.example.com', '*.example.com'), true);
  assert.equal(domainMatches('example.com', '*.example.com'), false);
  assert.equal(domainMatches('example.com', 'example.com'), true);
  const p = policy({
    network: { mode: 'proxy', allowDomains: ['*.example.com'], denyDomains: ['bad.example.com'] },
  });
  assert.equal(evaluateDomain(p, 'api.example.com').allowed, true);
  assert.equal(evaluateDomain(p, 'bad.example.com').allowed, false);
  assert.equal(evaluateDomain(p, 'other.org').allowed, false);
});

test('network off blocks everything, open allows non-denied', () => {
  assert.equal(evaluateDomain(policy(), 'example.com').allowed, false);
  const open = policy({ network: { mode: 'open', allowDomains: [], denyDomains: ['x.org'] } });
  assert.equal(evaluateDomain(open, 'example.com').allowed, true);
  assert.equal(evaluateDomain(open, 'x.org').allowed, false);
});

test('command rules match basename and argument prefixes', () => {
  const p = policy({ commands: { allow: ['git status', 'npm test*'], deny: ['rm'] } });
  assert.equal(evaluateCommand(p, ['/usr/bin/git', 'status', '--short']).allowed, true);
  assert.equal(evaluateCommand(p, ['git', 'push']).allowed, false);
  assert.equal(evaluateCommand(p, ['npm', 'test:unit']).allowed, true);
  assert.equal(evaluateCommand(p, ['rm', '-rf', '/']).allowed, false);
});

test('empty command allowlist permits any non-denied command', () => {
  const p = policy({ commands: { allow: [], deny: ['curl'] } });
  assert.equal(evaluateCommand(p, ['ls']).allowed, true);
  assert.equal(evaluateCommand(p, ['curl', 'https://example.com']).allowed, false);
});
