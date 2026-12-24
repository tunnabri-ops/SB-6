# SB-6

A policy sandbox for agent and MCP commands. You write one JSON policy —
which paths may be read or written, which domains may be reached, which
commands may run, which environment variables survive — and SB-6 runs the
command under those rules, using OS sandboxing where the host supports it.

Zero dependencies. Node.js 18 or newer.

## Why

Coding agents and local MCP servers run with your full user account by
default: they can read `~/.ssh`, write anywhere, and reach any host. SB-6
puts a least-privilege envelope around one command at a time, without a
container.

## Quick start

```sh
node bin/sb6.js init                 # writes sb6.policy.json
node bin/sb6.js doctor               # which OS backend is available here?
node bin/sb6.js run sb6.policy.json -- npm test
```

The starter policy allows writes only inside the current directory, denies
reads of `~/.ssh`, `~/.aws` and `~/.gnupg`, turns the network off, and
passes only `PATH`, `LANG` and `TERM` through the environment.

Ask what a policy would decide before running anything:

```sh
node bin/sb6.js explain sb6.policy.json read ~/.ssh/id_rsa
# DENY - covered by denyRead /home/you/.ssh

node bin/sb6.js explain sb6.policy.json write ./src/index.js
# ALLOW - covered by allowWrite /home/you/project

node bin/sb6.js explain sb6.policy.json command git push
```

Or open the local studio (evaluate only — it never runs a command):

```sh
node bin/sb6.js studio               # http://127.0.0.1:4176
```

## Policy format

```json
{
  "name": "agent",
  "filesystem": {
    "allowRead": [],
    "denyRead": ["~/.ssh", "~/.aws", "~/.gnupg"],
    "allowWrite": ["."],
    "denyWrite": [".git"]
  },
  "network": {
    "mode": "off",
    "allowDomains": ["registry.npmjs.org", "*.github.com"],
    "denyDomains": []
  },
  "commands": {
    "allow": ["git status", "npm test*"],
    "deny": ["rm", "curl"]
  },
  "env": { "allow": ["PATH", "LANG", "TERM"], "set": {} },
  "limits": { "timeoutMs": 30000, "maxOutputBytes": 1048576 },
  "requireOsSandbox": false
}
```

Rules:

- **Reads are deny-then-allow.** A read is permitted unless a `denyRead`
  root covers it. An `allowRead` root re-opens part of a denied tree; when
  both cover a path, the more specific root wins.
- **Writes are allow-only.** A write needs an `allowWrite` root, and
  `denyWrite` always wins.
- **Network modes:** `off` blocks everything, `proxy` routes HTTP/HTTPS
  through a local filtering proxy that enforces `allowDomains`
  (`*.example.com` matches subdomains), `open` permits anything not in
  `denyDomains`. Denied domains always win.
- **Commands** match on the basename of `argv[0]` plus an argument prefix:
  `"git status"` allows `git status --short` but not `git push`; a token
  ending in `*` is a prefix match. An empty `allow` list permits any
  command that is not denied. Commands always run without a shell.
- **Environment** is scrubbed to `env.allow` plus `env.set`. `HOME` is set
  to the working directory unless you allow or set it yourself.
- **Limits:** the whole process group is killed on timeout, and captured
  output is capped at `maxOutputBytes` with a truncation flag.

Paths may use `~` and are resolved relative to the policy file.

## Backends and honest limits

`sb6 doctor` reports what your host supports:

| Backend | Platform | Enforcement |
|---|---|---|
| `bubblewrap` | Linux with `bwrap` | Read-only root filesystem, writable `allowWrite` binds, hidden `denyRead` trees, network namespace removed in `off` mode |
| `seatbelt` | macOS with `sandbox-exec` | Generated Seatbelt profile from the policy |
| `policy` | anywhere else | Command check, environment scrubbing, timeout and output limits only — filesystem and network rules are **not** enforced against the child |

Set `"requireOsSandbox": true` to refuse to run at all when no OS backend
is available, instead of silently degrading.

Known limits, stated plainly:

- In `proxy` mode, filtering applies to programs that honour
  `HTTP_PROXY`/`HTTPS_PROXY`. A program that opens raw sockets bypasses the
  proxy. Use `off` mode with an OS backend for hard network isolation.
- The bubblewrap backend needs user namespaces; some hardened hosts and
  containers disable them. `doctor` probes with a real throwaway sandbox
  rather than trusting that the binary exists, and a run in `off` mode
  refuses to proceed if network isolation is unavailable (override with
  `--allow-degraded-network`).
- The seatbelt profile is generated from the policy and unit-tested, but
  has not been exercised on a real Mac by the author.
- This is a guardrail for commands you choose to run, not a security
  boundary against a hostile binary with a kernel exploit.

## Audit log

```sh
node bin/sb6.js run sb6.policy.json --audit audit.jsonl -- npm test
node bin/sb6.js audit audit.jsonl
```

Each run appends one JSON line: policy name, argv, backend, exit code,
timeout/truncation flags and duration.

## MCP server

Agents can check a policy before acting, through a read-only MCP stdio
server (no tool runs a command):

```sh
node bin/sb6.js mcp
```

Tools: `validate_policy`, `evaluate_path`, `evaluate_domain`,
`evaluate_command`, `doctor`.

## Library use

```js
const { loadPolicy } = require('./src/policy');
const { runCommand } = require('./src/runner');

const { policy, dir } = loadPolicy('sb6.policy.json');
const result = await runCommand(policy, ['npm', 'test'], { baseDir: dir });
console.log(result.exitCode, result.backend, result.stdout);
```

## Tests

```sh
npm test
```

28 tests covering policy evaluation, the runner (environment scrubbing,
timeout, output cap, audit), the filtering proxy, the studio, the MCP
server, and — where bubblewrap is available — real OS enforcement of write
rules, hidden `denyRead` trees and network-off loopback blocking. Backend
tests skip cleanly on hosts without bubblewrap.

## Inspired by

Inspired by [anthropics/sandbox-runtime](https://github.com/anthropics/sandbox-runtime),
which brought OS-level filesystem and network restrictions for agent
commands into the spotlight. SB-6 is an independent, original
implementation with its own policy format.

## License

MIT
