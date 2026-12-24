---
name: sb-6
description: Run agent or MCP commands under a JSON sandbox policy (filesystem, network, command and environment rules) with OS enforcement where available. Use before running untrusted or agent-generated commands.
---

# SB-6

1. Create a policy: `node bin/sb6.js init` writes `sb6.policy.json`
   (writes only in the current directory, credential folders unreadable,
   network off, scrubbed environment).
2. Check the host: `node bin/sb6.js doctor` reports the backend
   (`bubblewrap`, `seatbelt`, or policy-only fallback).
3. Preview decisions: `node bin/sb6.js explain sb6.policy.json read ~/.ssh/id_rsa`,
   or use the read-only MCP server (`node bin/sb6.js mcp`) tools
   `evaluate_path`, `evaluate_domain`, `evaluate_command`.
4. Run under the policy:
   `node bin/sb6.js run sb6.policy.json --audit audit.jsonl -- <command> [args...]`

Rules to remember: reads are deny-then-allow, writes are allow-only with
denyWrite winning, `proxy` network mode only filters proxy-aware programs,
and `requireOsSandbox: true` refuses to run without an OS backend.
