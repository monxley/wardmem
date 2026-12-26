# Changelog

## 0.5.2

Bugfix release for the loopback HTTP MCP server and the optional SSH-tunnel stdio bridge.

- Add `contrib/wardmem_bridge.py`, a self-healing stdio-to-HTTP MCP bridge over a loopback SSH tunnel. Config lives under `--config-dir` / `WARDMEM_CONFIG_DIR` / `~/.config/wardmem`. The bridge discards ssh stderr, reaps exited tunnel processes, restarts on a fresh local port with capped backoff, and re-initializes the MCP session after HTTP 404 or a transport reconnect.
- Retry read-only and idempotent MCP methods once after recovery. Mutating `tools/call` methods are not retried unless `--retry-mutations` is set; the bridge reconnects and returns a structured error so the next call can succeed cleanly.
- Shut down `wardmem serve --transport http` on `SIGTERM` / `SIGINT` with graceful connection drain and MCP session cancellation. After a restart, a stale `Mcp-Session-Id` returns HTTP 404 and a fresh `initialize` succeeds.
- Cover the bridge with `contrib/wardmem_bridge_test.py` and run that test in CI.

## 0.5.1

Security, correctness, and reliability hotfix: hash-verified namespace-confined sync, local trust downgrade for remote notes, PQNoise-bound sync sessions, UTF-8-safe snippets, independent sketches, and mixed-state PSD entropy.
