'use strict';

const readline = require('node:readline');
const { validatePolicy, normalizePolicy } = require('./policy');
const { evaluateRead, evaluateWrite, evaluateDomain, evaluateCommand } = require('./evaluate');
const { doctor } = require('./backends');

// Read-only MCP stdio server: agents can ask what a policy would decide
// before they act, but no tool here runs a command or changes anything.
const TOOLS = [
  {
    name: 'validate_policy',
    description: 'Validate an SB-6 sandbox policy object. Returns { valid, errors }.',
    inputSchema: { type: 'object', properties: { policy: { type: 'object' } }, required: ['policy'] },
  },
  {
    name: 'evaluate_path',
    description: 'Decide whether a policy allows reading or writing a path. Args: policy, path, access ("read" or "write").',
    inputSchema: {
      type: 'object',
      properties: {
        policy: { type: 'object' },
        path: { type: 'string' },
        access: { type: 'string', enum: ['read', 'write'] },
      },
      required: ['policy', 'path', 'access'],
    },
  },
  {
    name: 'evaluate_domain',
    description: 'Decide whether a policy allows network access to a host. Args: policy, host.',
    inputSchema: {
      type: 'object',
      properties: { policy: { type: 'object' }, host: { type: 'string' } },
      required: ['policy', 'host'],
    },
  },
  {
    name: 'evaluate_command',
    description: 'Decide whether a policy allows a command argv array. Args: policy, argv.',
    inputSchema: {
      type: 'object',
      properties: {
        policy: { type: 'object' },
        argv: { type: 'array', items: { type: 'string' } },
      },
      required: ['policy', 'argv'],
    },
  },
  {
    name: 'doctor',
    description: 'Report which OS sandbox backend is available on this host.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function callTool(name, args) {
  if (name === 'doctor') return doctor();
  const errors = validatePolicy(args.policy);
  if (name === 'validate_policy') return { valid: errors.length === 0, errors };
  if (errors.length > 0) throw new Error(`invalid policy: ${errors.join('; ')}`);
  const policy = normalizePolicy(args.policy);
  if (name === 'evaluate_path') {
    return args.access === 'write'
      ? evaluateWrite(policy, args.path, process.cwd())
      : evaluateRead(policy, args.path, process.cwd());
  }
  if (name === 'evaluate_domain') return evaluateDomain(policy, args.host);
  if (name === 'evaluate_command') return evaluateCommand(policy, args.argv);
  throw new Error(`unknown tool: ${name}`);
}

function handleMessage(message) {
  if (message.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'sb-6', version: '1.0.0' },
      },
    };
  }
  if (message.method === 'tools/list') {
    return { jsonrpc: '2.0', id: message.id, result: { tools: TOOLS } };
  }
  if (message.method === 'tools/call') {
    try {
      const result = callTool(message.params.name, message.params.arguments || {});
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] },
      };
    } catch (error) {
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { isError: true, content: [{ type: 'text', text: error.message }] },
      };
    }
  }
  if (message.id === undefined) return null; // notification
  return {
    jsonrpc: '2.0',
    id: message.id,
    error: { code: -32601, message: `method not found: ${message.method}` },
  };
}

function serveMcp(input = process.stdin, output = process.stdout) {
  const lines = readline.createInterface({ input });
  lines.on('line', (line) => {
    if (!line.trim()) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    const response = handleMessage(message);
    if (response) output.write(`${JSON.stringify(response)}\n`);
  });
}

module.exports = { TOOLS, callTool, handleMessage, serveMcp };
