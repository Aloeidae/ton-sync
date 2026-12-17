# Realtime and offline CRDT sync

## Sub-features

- Live WebSocket `ton_sync_subscribe` and `ton_sync_publish` push notifications (`ton_sync_op`).
- Multi-chain Ed25519 signers (`SignerTON`, `SignerSolana`) verified by `ton-syncd`.
- Simultaneous offline Yjs edits, outbox replay, and byte-identical convergence on reconnect.

## How to get to it (user POV)

Start `ton-syncd` and open two `@ton-sync/client` sessions subscribed to the same `deriveCollectionId(domain, collection)`. Edit a shared `Y.Map` online, disconnect both clients, edit concurrently, and reconnect.

## Driving it with verify.mjs

Run `node .cursor/skills/verify-ton-sync/scripts/verify.mjs`. Inspect `.verify-evidence/latest.json` and assert `convergence.byteIdentical === true` and `convergence.entries === 3`.

## Gotchas

- Build `sdk/ts` first (`cd sdk/ts && npm run build`) so `sdk/ts/dist/index.js` exists before running `verify.mjs`.
- On Windows, `ton-syncd` must be built with `GOARCH=amd64`.
