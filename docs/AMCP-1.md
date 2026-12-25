# AMCP/1 — Anonymous Unlinkable MCP

AMCP/1 lets Cursor, Grok Bot, Codex, Claude, and other MCP clients keep talking ordinary local `stdio` MCP to `wardmem bridge`. Every network hop uses a fixed-size, timing-quantized, unlinkable protocol. Spend calls carry no `Authorization` header, cookie, OAuth token, `Mcp-Session-Id`, or client static key.

v0.1 local MCP (`wardmem serve --transport stdio|http`) stays backward-compatible.

## Roles

| Process | Purpose |
|---|---|
| `wardmem serve --transport amcp` | Vault owner. Noise TCP + `POST /amcp`. |
| `wardmem invite` | One-time pairing URI. |
| `wardmem connect` | Consume the invite and write `0600` credentials. |
| `wardmem bridge` | Local stdio MCP → unlinkable Spend frames. |
| `wardmem delegate` | Export `k` single-use tokens for a short-lived subagent. |

## Cryptography

Suite `1` (`ver = 1`, `suite_id = 1`):

- Ristretto255 VOPRF with batch DLEQ proofs (RFC 9497 style). Blind Schnorr is not used.
- Per-epoch keys `sk_{ns,cap,epoch}` derived from a server master seed. `pk = sk * G` is published in the mint response and bound by the DLEQ proof.
- Privacy Pass style single-use tokens `(t, N)` where `N = sk * H(t)`.
- Mint authenticates the paired client (Noise_IK on TCP, or X25519 MAC on HTTP).
- Spend uses Noise_NK: fresh client ephemeral only, authenticated to the server static key.
- Nullifier `BLAKE3("amcp1-nullifier" || ns || epoch || t)` is inserted atomically into an epoch-partitioned table.
- Double spend immediately sets the namespace to `QUARANTINE` without identifying the honest client.

Malformed Noise handshakes and frames are dropped with no error oracle.

## Metadata resistance

- Every request and response is a CBOR payload padded with CSPRNG bytes to `CELL_SIZE = 4096` **before** encryption.
- Server emission is quantized to `RESPONSE_SLOT_MS = 50`. Optional jitter is `0..10 ms` and can be set to `0` in tests.
- Internal FTS5 work is interrupted at `35 ms`; the best hits so far are returned in the same 4096-byte cell at the slot boundary.
- `propose_diode` writes land in `staging/` and always return `OK_QUEUED`.
- `LIST_ALL` and empty-corpus enumeration are rejected.
- `READ_QUOTA_PER_EPOCH = 30` bounds egress to 120 KiB / 10 min at the default epoch.

## Epochs and retries

- Default `EPOCH_SECS = 600`.
- Previous-epoch tokens remain valid for `15 s` after rotation on AMCP/1 grace, and v0.4 also accepts `epoch_lag = 1` so in-flight VOPRF/sync envelopes survive a full epoch rotation.
- Expired epoch nullifiers are deleted after the lagged epoch window.
- `wardmem bridge` pops and zeroizes a token **before** writing it to the socket. A network retry spends a fresh token. `propose_diode` carries a separate `idempotency_key` so a retry does not reuse the spent token and does not trip `QUARANTINE`.
- The local token pool is CSPRNG-shuffled before each spend.

## Transports

AMCP cells are transport-independent behind `AmcpTransport`.

1. Direct TCP Noise: `Noise_IK` for mint, `Noise_NK` for spend.
2. Stateless HTTP `POST /amcp`: per-call X25519 + ChaCha20-Poly1305 envelope. No client-IP logging.

The header always carries `ver: u8` and `suite_id: u16` so AMCP/2 can add PQNoise (`X25519 + ML-KEM-768`) and OHTTP/Tor transports without breaking AMCP/1 clients.

## CLI quickstart

```bash
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765 --noise-bind 127.0.0.1:8766
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for cursor --store "$HOME/.wardmem/amcp"
wardmem bridge --profile cursor --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile cursor --count 3 --cap read
wardmem quarantine-reset --data-dir ./data --namespace notes
```

`--store` must not live under `/workspace` and must not be group/other accessible. Key material is wiped with `zeroize`.

Point the MCP client at:

```json
{
  "mcpServers": {
    "wardmem": {
      "command": "wardmem",
      "args": ["bridge", "--profile", "cursor", "--store", "/home/you/.wardmem/amcp"]
    }
  }
}
```

## Threat model

AMCP/1 is aimed at a network observer, a relay, and a malicious server that tries to tag tokens.

| Threat | Mitigation |
|---|---|
| Link Spend calls to a paired client | Spend has no client static key; Noise_NK ephemeral only |
| Server tags tokens with a per-client VOPRF key | Batch DLEQ binds every `(M_i, Z_i)` to the published epoch pk |
| Length oracle on hits / errors / writes | Fixed 4096-byte cells |
| SQLite FTS timing oracle | 35 ms search cap + 50 ms emission slots |
| Duplicate vs new write oracle | Uniform `OK_QUEUED` |
| Retry replay self-quarantine | At-most-once token pop; fresh token on retry |
| Stolen token pool | Double-spend tripwire → namespace quarantine |
| Credential theft from the workspace | Fail-closed store path and permission checks |

AMCP/1 does not hide the fact that *some* client contacted the server, and it does not replace host security. Pairing and mint are authenticated; only Spend is unlinkable.

## OHTTP / Tor deployment

Keep `wardmem` on loopback:

```bash
wardmem serve --vault /var/lib/wardmem/vault --data-dir /var/lib/wardmem/data \
  --transport amcp --bind 127.0.0.1:8765 --noise-bind 127.0.0.1:8766
```

OHTTP (RFC 9458): point the relay at `http://127.0.0.1:8765/amcp`. The gateway sees only the sealed envelope.

Tor onion v3: publish a hidden service whose target is `127.0.0.1:8765`. Clients set the profile HTTP endpoint to the onion URL. Do not bind AMCP to a public interface.

## Future AMCP/2

`AmcpTransport` and the `ver` / `suite_id` header are the extension points for PQNoise and additional anonymous transports. AMCP/1 clients reject unknown versions and suites.
