#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { defaultPolicy, loadPolicy, validatePolicy } = require('../src/policy');
const { evaluateRead, evaluateWrite, evaluateDomain, evaluateCommand } = require('../src/evaluate');
const { doctor } = require('../src/backends');
const { runCommand } = require('../src/runner');
const { startStudio } = require('../src/server');
const { serveMcp } = require('../src/mcp');
const { readAudit } = require('../src/audit');

const USAGE = `sb6 - policy sandbox for agent and MCP commands

Usage:
  sb6 init [file]                       Write a starter policy (default sb6.policy.json)
  sb6 validate <policy.json>            Check a policy file
  sb6 explain <policy.json> <kind> <value>
                                        kind: read | write | domain | command
  sb6 doctor                            Show the OS sandbox backend on this host
  sb6 run <policy.json> [--cwd dir] [--audit file] -- <command> [args...]
  sb6 audit <file> [limit]              Show recent audit entries
  sb6 studio [port]                     Local policy studio (evaluate only, runs nothing)
  sb6 mcp                               Read-only MCP stdio server
`;

async function main(argv) {
  const [command, ...rest] = argv;

  if (!command || command === 'help' || command === '--help') {
    process.stdout.write(USAGE);
    return 0;
  }

  if (command === 'init') {
    const file = rest[0] || 'sb6.policy.json';
    if (fs.existsSync(file)) throw new Error(`${file} already exists`);
    fs.writeFileSync(file, `${JSON.stringify(defaultPolicy(), null, 2)}\n`);
    process.stdout.write(`wrote ${file}\n`);
    return 0;
  }

  if (command === 'validate') {
    const { policy } = loadPolicy(rest[0]);
    const errors = validatePolicy(policy);
    process.stdout.write(errors.length === 0 ? 'policy is valid\n' : `${errors.join('\n')}\n`);
    return errors.length === 0 ? 0 : 1;
  }

  if (command === 'explain') {
    const [file, kind, ...valueParts] = rest;
    const { policy, dir } = loadPolicy(file);
    const value = valueParts.join(' ');
    let decision;
    if (kind === 'read') decision = evaluateRead(policy, value, dir);
    else if (kind === 'write') decision = evaluateWrite(policy, value, dir);
    else if (kind === 'domain') decision = evaluateDomain(policy, value);
    else if (kind === 'command') decision = evaluateCommand(policy, valueParts);
    else throw new Error('kind must be read, write, domain or command');
    process.stdout.write(`${decision.allowed ? 'ALLOW' : 'DENY'} - ${decision.reason}\n`);
    return decision.allowed ? 0 : 1;
  }

  if (command === 'doctor') {
    process.stdout.write(`${JSON.stringify(doctor(), null, 2)}\n`);
    return 0;
  }

  if (command === 'run') {
    const separator = rest.indexOf('--');
    if (separator === -1 || separator === rest.length - 1) {
      throw new Error('usage: sb6 run <policy.json> [--cwd dir] [--audit file] -- <command> [args...]');
    }
    const flags = rest.slice(1, separator);
    const childArgv = rest.slice(separator + 1);
    const options = {};
    for (let i = 0; i < flags.length; i += 1) {
      if (flags[i] === '--cwd') options.cwd = flags[i + 1];
      if (flags[i] === '--audit') options.auditFile = flags[i + 1];
      if (flags[i] === '--allow-degraded-network') options.allowDegradedNetwork = true;
    }
    const { policy, dir } = loadPolicy(rest[0]);
    const result = await runCommand(policy, childArgv, { ...options, baseDir: dir });
    process.stdout.write(result.stdout);
    process.stderr.write(result.stderr);
    process.stderr.write(
      `[sb6] backend=${result.backend} exit=${result.exitCode} duration=${result.durationMs}ms`
      + `${result.timedOut ? ' timed-out' : ''}${result.truncated ? ' output-truncated' : ''}\n`,
    );
    return result.exitCode === null ? 1 : result.exitCode;
  }

  if (command === 'audit') {
    const entries = readAudit(rest[0], Number(rest[1]) || 20);
    for (const entry of entries) process.stdout.write(`${JSON.stringify(entry)}\n`);
    return 0;
  }

  if (command === 'studio') {
    const { port } = await startStudio(Number(rest[0]) || 4176);
    process.stdout.write(`SB-6 studio at http://127.0.0.1:${port} (evaluate only, runs nothing)\n`);
    return new Promise(() => {}); // serve until interrupted
  }

  if (command === 'mcp') {
    serveMcp();
    return new Promise(() => {});
  }

  throw new Error(`unknown command: ${command}\n\n${USAGE}`);
}

if (require.main === module) {
  main(process.argv.slice(2))
    .then((code) => { if (typeof code === 'number') process.exitCode = code; })
    .catch((error) => {
      process.stderr.write(`error: ${error.message}\n`);
      process.exitCode = 1;
    });
}

module.exports = { main };
