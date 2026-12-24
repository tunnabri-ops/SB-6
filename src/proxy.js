'use strict';

const http = require('node:http');
const net = require('node:net');
const { evaluateDomain } = require('./evaluate');

// A small filtering forward proxy for network.mode "proxy". HTTP requests
// arrive in absolute form; HTTPS arrives as CONNECT host:port. Both are
// checked against the domain policy before any connection is opened, so a
// denied host is refused without touching the network. Programs that ignore
// the proxy environment variables are not filtered by this layer; use
// network.mode "off" with an OS backend for hard isolation.
function createProxy(policy, onDecision) {
  const decide = (host) => {
    const decision = evaluateDomain(policy, host);
    if (onDecision) onDecision(decision);
    return decision;
  };

  const server = http.createServer((req, res) => {
    let target;
    try {
      target = new URL(req.url);
    } catch {
      res.writeHead(400).end('proxy expects an absolute URL');
      return;
    }
    if (!decide(target.hostname).allowed) {
      res.writeHead(403).end(`blocked by policy: ${target.hostname}`);
      return;
    }
    const headers = { ...req.headers, host: target.host };
    delete headers['proxy-connection'];
    const upstream = http.request(
      {
        hostname: target.hostname,
        port: target.port || 80,
        path: target.pathname + target.search,
        method: req.method,
        headers,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstream.on('error', (error) => {
      if (!res.headersSent) res.writeHead(502);
      res.end(`upstream error: ${error.message}`);
    });
    req.pipe(upstream);
  });

  server.on('connect', (req, clientSocket, head) => {
    const [host, portText] = req.url.split(':');
    const port = Number(portText) || 443;
    if (!decide(host).allowed) {
      clientSocket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    const upstream = net.connect(port, host, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on('error', () => clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'));
  });

  return server;
}

function startProxy(policy, onDecision) {
  return new Promise((resolve, reject) => {
    const server = createProxy(policy, onDecision);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, port, url: `http://127.0.0.1:${port}` });
    });
  });
}

module.exports = { createProxy, startProxy };
