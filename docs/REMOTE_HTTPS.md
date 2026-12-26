# Remote HTTPS deployment

`wardmem serve --transport http` binds **loopback only** (`127.0.0.1` or `::1`). The process never listens on a public interface and never terminates TLS itself.

Remote clients reach the server only through a TLS reverse proxy (Caddy, nginx, Cloudflare Tunnel, or Tailscale Serve). The proxy forwards to the loopback bind. Bearer tokens stay required.

**Never expose `wardmem` unencrypted, and never bind it to `0.0.0.0` or a public address.** A non-loopback `--bind` is rejected even when `--allowed-host` is set.

## Default Host and Origin checks

Without extra flags, HTTP requests must use a loopback `Host` (`127.0.0.1`, `localhost`, or `[::1]`) and, if present, a loopback `Origin`. Foreign values receive `403`. Missing or invalid Bearer tokens receive `401`.

## Reverse-proxy allowlists

When a TLS proxy forwards a public hostname, pass exact allowlist entries:

```bash
wardmem serve \
  --vault /var/lib/wardmem/vault \
  --data-dir /var/lib/wardmem/data \
  --transport http \
  --bind 127.0.0.1:8765 \
  --allowed-host wardmem.example.com \
  --allowed-origin https://app.example.com
```

Rules:

- Values are exact matches. Wildcards, userinfo (`user@host`), paths, query strings, and fragments are rejected at startup.
- Loopback hosts and origins remain allowed.
- `--allowed-host wardmem.example.com` also accepts `Host: wardmem.example.com:<port>`.
- `--allowed-origin` must include the scheme (`https://…`).
- Repeat the flags to allow more than one host or origin.

## Caddy

See [`examples/Caddyfile`](../examples/Caddyfile). Caddy terminates TLS on port 443 and proxies to `127.0.0.1:8765`. Keep the wardmem process on loopback.

## systemd

See [`examples/wardmem.service`](../examples/wardmem.service). Run as an unprivileged user. Store tokens in `tokens.json` (mode `0600`) under the data directory. `SIGTERM` and `SIGINT` drain in-flight HTTP requests and close MCP sessions so a restart does not leave clients with a silently dropped TCP connection. After restart, a stale `Mcp-Session-Id` receives `404` and the client must `initialize` again.

## Token rotation and revocation

1. Create a replacement token: `wardmem token add --data-dir /var/lib/wardmem/data --client-id <id> --namespace <ns> --capability read --capability propose`.
2. Point clients at the new Bearer token.
3. Stop the server, delete the old hash entry from `tokens.json`, then start the server again.
4. Optional expiry: pass `--expires-at` as an RFC 3339 timestamp when adding a token. Expired tokens fail closed.

Plaintext tokens are printed once at creation and never stored. Hashes are compared in constant time.

## wardgate

Place [`wardgate`](https://github.com/monxley/wardgate) in front of wardmem when you want default-deny tool policy. An example that allows read tools plus `memory_propose` is in [`examples/wardgate-wardmem-policy.yaml`](../examples/wardgate-wardmem-policy.yaml).
