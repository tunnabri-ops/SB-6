'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { defaultPolicy } = require('../src/policy');
const { startStudio } = require('../src/server');
const { handleMessage, callTool } = require('../src/mcp');

async function withStudio(fn) {
  const { server, port } = await startStudio(0);
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.close();
  }
}

test('studio serves the page and evaluates rules', async () => {
  await withStudio(async (base) => {
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /SB-6 policy studio/);

    const res = await fetch(`${base}/api/evaluate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ policy: defaultPolicy(), kind: 'domain', value: 'example.com' }),
    });
    const decision = await res.json();
    assert.equal(decision.allowed, false); // default network mode is off
  });
});

test('studio validates policies and has no run endpoint', async () => {
  await withStudio(async (base) => {
    const res = await fetch(`${base}/api/validate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ policy: { network: { mode: 'sometimes' } } }),
    });
    const body = await res.json();
    assert.equal(body.valid, false);

    const run = await fetch(`${base}/api/run`, { method: 'POST', body: '{}' });
    assert.equal(run.status, 404);
  });
});

test('mcp tools/list and tools/call work read-only', () => {
  const list = handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.ok(list.result.tools.some((tool) => tool.name === 'evaluate_path'));

  const call = handleMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'evaluate_domain',
      arguments: { policy: defaultPolicy(), host: 'example.com' },
    },
  });
  const decision = JSON.parse(call.result.content[0].text);
  assert.equal(decision.allowed, false);
});

test('mcp doctor and validation tools respond', () => {
  const report = callTool('doctor', {});
  assert.ok(['bubblewrap', 'seatbelt', 'policy'].includes(report.backend));
  assert.deepEqual(callTool('validate_policy', { policy: defaultPolicy() }), { valid: true, errors: [] });
});
