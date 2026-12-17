# ton-sync

[![CI](https://github.com/Aloeidae/ton-sync/actions/workflows/ci.yml/badge.svg)](https://github.com/Aloeidae/ton-sync/actions/workflows/ci.yml)

`ton-sync` replicates mutable CRDT state across peers on The Open Network without a central database. It wraps Yjs updates in signed Merkle-DAG envelopes, syncs offline gaps with Range-Based Set Reconciliation (RBSR), validates writers against an epoch-anchored Tolk smart contract (`SyncACL`), and stores compacted snapshots as TON Storage Bags.

[Use cases](#use-cases) | [Architecture](#architecture) | [Quick start](#quick-start) | [Paid pinning with HTTP 402](#paid-pinning-with-http-402) | [Repository map](#repository-map)

## Use cases

- **Dynamic `.ton` sites.** Add comments, shared documents, or live registries to static `ton-pages` sites viewed in `Tonnet-Browser` without renting a Postgres server.
- **Decentralized directories.** Replicate relay lists such as `tonnet-directory` or Bag indexes such as `piracy.ton` across peers with offline editing and automatic conflict resolution.
- **Multi-chain write access.** Verify updates signed by TON (Ed25519), Solana (Ed25519), or Ethereum (EIP-191 secp256k1) keys. All three map to a uniform 256-bit `AuthorID` inside `SyncACL`.
- **Volunteer or paid seeding.** Run `ton-syncd` as a free community seeder, or put `ton-http402-proxy` in front of `POST /v1/pin` to charge native `TON` or `USDT` per snapshot pin.

## Architecture

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| Wire envelope | `pkg/envelope`, `sdk/ts/src/envelope.ts` | Binary Merkle-DAG envelope supporting `SignerTON`, `SignerSolana`, and `SignerEthereum` with `CodecYjsV1`, `CodecYjsV2Gzip`, and `CodecRawJSON`. |
| Peer transport | `pkg/transport` | Single `adnl.Peer` per remote node using `tonutils-go`. Small op pushes (`<= 1100 B`) use ADNL `Query`. RBSR steps and chunked `MsgFetchOps` batches use RLDP V2 (`4 MiB` transfer cap). |
| Set reconciliation | `pkg/rbsr` | Negentropy-style RBSR (`B=16, K=16`) that isolates missing ops in 2 to 3 round trips. |
| On-chain ACL and DAG store | `contracts/sync_acl.tolk`, `pkg/acl`, `pkg/store` | Tolk 1.5 `SyncACL` with immutable `[grantedEpoch, revokedEpoch)` intervals, per-epoch `modeHistory`, `Cell<Checkpoint>` backdate anchors, and an order-independent quarantine queue. |
| Browser bridge | `pkg/bridge`, `sdk/ts` | `tonutils-bridge`-compatible JSON-RPC 2.0 WebSocket methods (`ton_sync_subscribe`, `ton_sync_publish`, `ton_sync_reconcile`, and `ton_sync_op` notifications). |
| Snapshots and HTTP 402 | `pkg/snapshot` | Content-addressed `.bag` storage with persisted `index.json`, `POST /v1/pin`, `GET /v1/snapshots/{collection}`, and an `x402` client that caches `X-Payment-Session` tokens. |

## Quick start

Install Go 1.26 and Node.js 20 before running these commands. On Windows, set `GOARCH=amd64` because `tonutils-go` requires 64-bit atomic alignment.

1. Run the Go test suite:

```bash
go test -v ./...
```

2. Start `ton-syncd` for a local collection (persists ops to `ops.wal` and the node key to `node.key` inside `-data`):

```bash
go run ./cmd/ton-syncd \
  -adnl 127.0.0.1:0 \
  -ws 127.0.0.1:8765 \
  -http 127.0.0.1:8402 \
  -data .ton-sync-data \
  -domain directory.ton \
  -collection relays
```

To enforce on-chain `SyncACL` authorization via TON liteservers and sync with remote peers, pass `-acl-contract`, `-network`, and `-peers`:

```bash
go run ./cmd/ton-syncd \
  -acl-contract EQ... \
  -network testnet \
  -peers 203.0.113.10:19000@<64hexPubKey>
```

3. Build and test the TypeScript SDK against a live `ton-syncd` process:

```bash
cd sdk/ts
npm install
npm run build
npm test
```

4. Run the end-to-end verification script from the repository root:

```bash
node .cursor/skills/verify-ton-sync/scripts/verify.mjs
```

The script compiles `ton-syncd`, checks `/_health`, syncs a TON writer and a Solana writer across an offline partition, pins a gzipped Yjs V2 snapshot, and writes proof output to `.verify-evidence/latest.json`.

5. Run the `tonnet-directory` example against a running `ton-syncd`:

```bash
cd sdk/ts
npx tsx ../../examples/tonnet-directory/demo.ts
```

## Paid pinning with HTTP 402

By default, `ton-syncd` accepts free volunteer pins on `http://127.0.0.1:8402`. To charge `TON` or `USDT` per pin, run [`ton-http402-proxy`](../ton-http402-proxy) in front of `ton-syncd`:

```bash
UPSTREAM_URL=http://127.0.0.1:8402 \
TON_PAY_TO=EQ... \
PRICE_NANOTON=10000000 \
PROXY_SECRET=change-me \
npm start
```

Point `TonSyncClient` (`pinUrl`) or Go `snapshot.NewPinClient` at the proxy address (`http://127.0.0.1:4020`). Both clients parse `HTTP 402` `PAYMENT-REQUIRED` headers, invoke your payment callback, and reuse `X-Payment-Session` prepaid credit tokens on later calls.

## Repository map

```text
ton-sync/
├── cmd/ton-syncd/              # Daemon CLI (ADNL and RLDP node, WebSocket bridge, pinning HTTP API)
├── contracts/sync_acl.tolk     # Tolk 1.5 epoch-anchored multi-chain SyncACL contract
├── pkg/
│   ├── envelope/               # Binary Merkle-DAG envelope and TON, Solana, and Ethereum verifiers
│   ├── rbsr/                   # Range-Based Set Reconciliation (B=16, K=16)
│   ├── acl/                    # Epoch ACL interface, MemoryACL, and TONContractACL
│   ├── store/                  # DAG store, quarantine queue, backdate guard, and state root
│   ├── transport/              # tonutils-go ADNL Query and RLDP V2 peer sync
│   ├── bridge/                 # JSON-RPC 2.0 WebSocket gateway
│   └── snapshot/               # Bag persistence HTTP service and x402 PinClient
├── sdk/ts/                     # @ton-sync/client (Yjs adapter, WebSocket client, and x402 pin client)
├── examples/tonnet-directory/  # Decentralized Tonnet relay directory example
└── .cursor/skills/verify-ton-sync/ # Project-local verification skill and feature map
```
