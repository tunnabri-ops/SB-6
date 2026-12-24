'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { validatePolicy, normalizePolicy, defaultPolicy } = require('./policy');
const { evaluateRead, evaluateWrite, evaluateDomain, evaluateCommand } = require('./evaluate');
const { doctor } = require('./backends');

// Local policy studio. It only evaluates rules; there is deliberately no
// endpoint that runs a command, so the studio itself stays safe to leave
// open. Bound to 127.0.0.1 only.
function createStudioServer() {
  const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');

  return http.createServer((req, res) => {
    const sendJson = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.method === 'GET' && req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(indexHtml);
      return;
    }
    if (req.method === 'GET' && req.url === '/api/doctor') {
      sendJson(200, doctor());
      return;
    }
    if (req.method === 'GET' && req.url === '/api/default-policy') {
      sendJson(200, defaultPolicy());
      return;
    }
    if (req.method === 'POST' && (req.url === '/api/validate' || req.url === '/api/evaluate')) {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        let parsed;
        try {
          parsed = JSON.parse(body || '{}');
        } catch (error) {
          sendJson(400, { error: `invalid JSON: ${error.message}` });
          return;
        }
        const errors = validatePolicy(parsed.policy);
        if (req.url === '/api/validate') {
          sendJson(200, { valid: errors.length === 0, errors });
          return;
        }
        if (errors.length > 0) {
          sendJson(400, { error: 'invalid policy', errors });
          return;
        }
        const policy = normalizePolicy(parsed.policy);
        const baseDir = process.cwd();
        try {
          let decision;
          if (parsed.kind === 'read') decision = evaluateRead(policy, parsed.value, baseDir);
          else if (parsed.kind === 'write') decision = evaluateWrite(policy, parsed.value, baseDir);
          else if (parsed.kind === 'domain') decision = evaluateDomain(policy, parsed.value);
          else if (parsed.kind === 'command') decision = evaluateCommand(policy, String(parsed.value).split(/\s+/).filter(Boolean));
          else {
            sendJson(400, { error: 'kind must be read, write, domain or command' });
            return;
          }
          sendJson(200, decision);
        } catch (error) {
          sendJson(400, { error: error.message });
        }
      });
      return;
    }
    sendJson(404, { error: 'not found' });
  });
}

function startStudio(port = 4176) {
  return new Promise((resolve, reject) => {
    const server = createStudioServer();
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

module.exports = { createStudioServer, startStudio };
