'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { normalizePolicy } = require('../src/policy');
const { startProxy } = require('../src/proxy');

function proxyPolicy(allowDomains) {
  return normalizePolicy({
    network: { mode: 'proxy', allowDomains, denyDomains: [] },
  });
}

function requestViaProxy(proxyPort, url) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: proxyPort, path: url, method: 'GET' },
      (res) => {
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, body }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('proxy forwards allowed hosts and blocks the rest', async () => {
  const origin = http.createServer((req, res) => res.end('origin-ok'));
  await new Promise((resolve) => origin.listen(0, '127.0.0.1', resolve));
  const { server, port } = await startProxy(proxyPolicy(['127.0.0.1']));
  try {
    const allowed = await requestViaProxy(port, `http://127.0.0.1:${origin.address().port}/`);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body, 'origin-ok');

    const blocked = await requestViaProxy(port, 'http://example.com/');
    assert.equal(blocked.status, 403);
  } finally {
    server.close();
    origin.close();
  }
});

test('proxy refuses CONNECT to a denied host', async () => {
  const { server, port } = await startProxy(proxyPolicy(['allowed.example.com']));
  try {
    const response = await new Promise((resolve, reject) => {
      const socket = net.connect(port, '127.0.0.1', () => {
        socket.write('CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\n\r\n');
      });
      let data = '';
      socket.on('data', (chunk) => { data += chunk; });
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });
    assert.match(response, /403/);
  } finally {
    server.close();
  }
});
