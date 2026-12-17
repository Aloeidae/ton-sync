# ADNL and RLDP peer sync

## Sub-features

- Two-plane P2P node on a single `adnl.Peer`: ADNL `Query` (`<= 1100 B`) for small op pushes and RLDP V2 (`4 MiB` max) for RBSR steps and chunked `MsgFetchOps` batches.
- Range-Based Set Reconciliation (`B=16, K=16`) catching up offline peers.

## How to get to it (user POV)

Start two `ton-syncd` daemons, connect them over ADNL UDP, write ops on one node, and run `SyncWithPeer` to converge both stores.

## Driving it with verify.mjs

Run `GOARCH=amd64 go test -v ./pkg/transport ./pkg/rbsr`.

## Gotchas

- `rldp.NewClientV2` overwrites `peer.SetCustomMessageHandler`, so control messages must use `peer.Query` (`SetQueryHandler`), never `SendCustomMessage`.
- `MsgRBSRStep` routes over RLDP V2 so replies for 300+ ops do not hit ADNL's 8320-byte `HugePacketMaxSz` limit.
