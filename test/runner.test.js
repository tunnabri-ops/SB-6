'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { normalizePolicy } = require('../src/policy');
const { runCommand } = require('../src/runner');
const { doctor, seatbeltProfile } = require('../src/backends');
const { readAudit } = require('../src/audit');

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sb6-test-'));
}

function makePolicy(dir, overrides = {}) {
  return normalizePolicy({
    name: 'test',
    filesystem: { allowRead: [], denyRead: [], allowWrite: [dir], denyWrite: [] },
    network: { mode: 'off', allowDomains: [], denyDomains: [] },
    commands: { allow: [], deny: [] },
    env: { allow: ['PATH'], set: {} },
    limits: { timeoutMs: 10000, maxOutputBytes: 65536 },
    ...overrides,
  });
}

test('runs a command and captures output', async () => {
  const dir = tempDir();
  const result = await runCommand(makePolicy(dir), [process.execPath, '-e', 'console.log("hello")'], {
    baseDir: dir, cwd: dir, backend: 'policy',
  });
  assert.equal(result.exitCode, 0);
  assert.equal(result.stdout.trim(), 'hello');
  assert.equal(result.osEnforced, false);
});

test('refuses a denied command before running it', async () => {
  const dir = tempDir();
  const policy = makePolicy(dir, { commands: { allow: [], deny: ['node'] } });
  await assert.rejects(
    runCommand(policy, [process.execPath, '-e', 'console.log(1)'], { baseDir: dir, cwd: dir, backend: 'policy' }),
    /command refused/,
  );
});

test('environment is scrubbed to the allowlist', async () => {
  const dir = tempDir();
  process.env.SB6_TEST_SECRET = 'should-not-leak';
  try {
    const result = await runCommand(
      makePolicy(dir),
      [process.execPath, '-e', 'console.log(process.env.SB6_TEST_SECRET || "absent")'],
      { baseDir: dir, cwd: dir, backend: 'policy' },
    );
    assert.equal(result.stdout.trim(), 'absent');
  } finally {
    delete process.env.SB6_TEST_SECRET;
  }
});

test('timeout kills a long-running command', async () => {
  const dir = tempDir();
  const result = await runCommand(
    makePolicy(dir),
    [process.execPath, '-e', 'setTimeout(() => {}, 30000)'],
    { baseDir: dir, cwd: dir, backend: 'policy', timeoutMs: 300 },
  );
  assert.equal(result.timedOut, true);
});

test('output is capped and flagged as truncated', async () => {
  const dir = tempDir();
  const result = await runCommand(
    makePolicy(dir),
    [process.execPath, '-e', 'process.stdout.write("x".repeat(100000))'],
    { baseDir: dir, cwd: dir, backend: 'policy', maxOutputBytes: 1000 },
  );
  assert.equal(result.truncated, true);
  assert.equal(result.stdout.length, 1000);
});

test('requireOsSandbox refuses to run without a backend', async () => {
  const dir = tempDir();
  const policy = makePolicy(dir, { requireOsSandbox: true });
  await assert.rejects(
    runCommand(policy, [process.execPath, '-e', ''], { baseDir: dir, cwd: dir, backend: 'policy' }),
    /requires an OS sandbox/,
  );
});

test('audit log records runs', async () => {
  const dir = tempDir();
  const auditFile = path.join(dir, 'audit.jsonl');
  await runCommand(makePolicy(dir), [process.execPath, '-e', ''], {
    baseDir: dir, cwd: dir, backend: 'policy', auditFile,
  });
  const entries = readAudit(auditFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].policy, 'test');
  assert.equal(entries[0].exitCode, 0);
});

test('seatbelt profile encodes the policy', () => {
  const dir = tempDir();
  const profile = seatbeltProfile(makePolicy(dir), dir);
  assert.match(profile, /\(deny default\)/);
  assert.ok(profile.includes(`(allow file-write* (subpath "${dir}"))`));
});

test('bubblewrap backend enforces write and denyRead rules', async (t) => {
  const report = doctor();
  if (report.backend !== 'bubblewrap') {
    t.skip(`no bubblewrap backend on this host (${report.note})`);
    return;
  }
  const dir = tempDir();
  const secretDir = path.join(dir, 'secret');
  fs.mkdirSync(secretDir);
  fs.writeFileSync(path.join(secretDir, 'key.txt'), 'top-secret');
  const policy = makePolicy(dir, {
    filesystem: { allowRead: [], denyRead: [secretDir], allowWrite: [dir], denyWrite: [] },
  });
  const script = `
    const fs = require('node:fs');
    fs.writeFileSync(${JSON.stringify(path.join(dir, 'inside.txt'))}, 'ok');
    let outside = 'wrote';
    try { fs.writeFileSync('/etc/sb6-outside-test', 'no'); } catch { outside = 'blocked'; }
    let secret = 'visible';
    try { secret = fs.readFileSync(${JSON.stringify(path.join(secretDir, 'key.txt'))}, 'utf8'); } catch { secret = 'hidden'; }
    console.log(JSON.stringify({ outside, secret }));
  `;
  const result = await runCommand(policy, [process.execPath, '-e', script], {
    baseDir: dir, cwd: dir, allowDegradedNetwork: true,
  });
  assert.equal(result.backend, 'bubblewrap');
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(fs.readFileSync(path.join(dir, 'inside.txt'), 'utf8'), 'ok');
  const outcome = JSON.parse(result.stdout.trim());
  assert.equal(outcome.outside, 'blocked');
  assert.notEqual(outcome.secret, 'top-secret');
});

test('bubblewrap network-off blocks loopback connections', async (t) => {
  const report = doctor();
  if (report.backend !== 'bubblewrap' || report.bubblewrap.networkIsolation !== true) {
    t.skip('bubblewrap network isolation unavailable on this host');
    return;
  }
  const net = require('node:net');
  const server = net.createServer((socket) => socket.end('hi'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const dir = tempDir();
    const script = `
      const net = require('node:net');
      const socket = net.connect(${server.address().port}, '127.0.0.1');
      socket.on('connect', () => { console.log('connected'); process.exit(0); });
      socket.on('error', () => { console.log('blocked'); process.exit(0); });
      setTimeout(() => { console.log('timeout'); process.exit(0); }, 3000);
    `;
    const result = await runCommand(makePolicy(dir), [process.execPath, '-e', script], {
      baseDir: dir, cwd: dir,
    });
    assert.equal(result.stdout.trim(), 'blocked');
  } finally {
    server.close();
  }
});
