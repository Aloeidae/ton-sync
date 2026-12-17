---
name: verify-ton-sync
description: "Verify ton-sync end to end by launching an isolated ton-syncd daemon, checking health, driving real WebSocket CRDT sync and HTTP 402 Bag pinning, and saving proof artifacts. Reach for this skill after any change to cmd/ton-syncd, pkg/, contracts/sync_acl.tolk, or sdk/ts."
---

# Verify ton-sync

This skill drives a real compiled `ton-syncd` binary over live WebSocket JSON-RPC 2.0 and HTTP endpoints, then records proof artifacts in `.verify-evidence/latest.json`.

## Surface and isolation

- **Primary surfaces:** `ton-syncd` CLI daemon (ADNL UDP, WebSocket JSON-RPC 2.0, HTTP pinning API), `@ton-sync/client` TypeScript SDK, and `contracts/sync_acl.tolk`.
- **Isolation:** Multiple instances run side by side cleanly by passing distinct `-adnl 127.0.0.1:0`, `-ws 127.0.0.1:<port>`, `-http 127.0.0.1:<port>`, and `-data <tempdir>` flags.

## Launch

Build `ton-syncd` with `GOARCH=amd64` (required on Windows because `tonutils-go` panics on 32-bit `windows/386`) and start an isolated instance with an empty data directory:

```bash
GOARCH=amd64 go build -o .verify-tmp/ton-syncd ./cmd/ton-syncd
.verify-tmp/ton-syncd \
  -adnl 127.0.0.1:0 \
  -ws 127.0.0.1:<wsPort> \
  -http 127.0.0.1:<httpPort> \
  -data .verify-tmp/bags \
  -domain directory.ton \
  -collection relays \
  -open=true
```

Ready condition: `GET http://127.0.0.1:<httpPort>/_health` returns HTTP 200 with `{"ok":true,"service":"ton-sync-pin"}`.

## Doctor

Run this read-only check before driving a running instance:

```bash
curl -fsS http://127.0.0.1:<httpPort>/_health
```

Confirm the JSON response contains `"ok":true` and `"service":"ton-sync-pin"`. Also confirm `go test ./...` passes from the repo root.

## Drive

Run the bundled verification helper from the repo root:

```bash
node .cursor/skills/verify-ton-sync/scripts/verify.mjs
```

The script compiles `ton-syncd`, picks free ephemeral TCP ports, launches the daemon in a temp data directory, checks `/_health`, drives two `@ton-sync/client` peers (TON Ed25519 + Solana Ed25519) through online sync, simultaneous offline edits, reconnect convergence, and `POST /v1/pin` + `GET /v1/snapshots/{collection}` persistence, then terminates only the child PID it spawned.

## Evidence

Proof artifacts are written to `.verify-evidence/latest.json` (never deleted by cleanup). Each proof records:

- Binary build status and ephemeral ports used.
- Doctor `/_health` HTTP status and body.
- Online edit propagation result and offline-reconnect converged Yjs SHA-256 hashes for both peers.
- Pinned `bagId`, byte size, and `GET /v1/snapshots/{collection}` readback status.

Proof standards:

- Exercise the real compiled `ton-syncd` binary and real WebSocket/HTTP sockets, not in-memory mocks.
- Record both the action and the resulting observable state (both clients' converged SHA-256 and on-disk Bag file existence).

## Cleanup

Teardown kills only the spawned child process PID (`proc.kill()`) and removes `.verify-tmp/` (the scratch binary and temp bags). Never kill by process name (`ton-syncd`), and never delete `.verify-evidence/`.

## Helpers

- [scripts/verify.mjs](scripts/verify.mjs): self-contained launcher, doctor, driver, evidence writer, and PID-scoped teardown. Invoke with `node .cursor/skills/verify-ton-sync/scripts/verify.mjs` from the `ton-sync` repo root.
- [features/README.md](features/README.md): feature map indexing all user-facing journeys.
