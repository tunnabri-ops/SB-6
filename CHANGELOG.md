# Changelog

## 1.0.0 - 2026-12-24

- Policy format for filesystem (deny-then-allow reads, allow-only writes),
  network (`off` / `proxy` / `open` with domain allow and deny lists),
  commands (basename plus argument-prefix rules) and environment scrubbing.
- Runner with no-shell spawn, process-group timeout kill, output cap and
  JSONL audit log.
- OS backends: bubblewrap on Linux (read-only root, writable binds, hidden
  denyRead trees, network namespace removal), generated Seatbelt profile on
  macOS, and an honestly-labelled policy-only fallback.
- Filtering HTTP/CONNECT proxy for `proxy` network mode.
- CLI (`init`, `validate`, `explain`, `doctor`, `run`, `audit`, `studio`,
  `mcp`), local evaluate-only studio, and a read-only MCP stdio server.
