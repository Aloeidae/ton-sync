# Epoch ACL and writer revocation

## Sub-features

- Immutable `[grantedEpoch, revokedEpoch)` writer intervals in `contracts/sync_acl.tolk` and `pkg/acl`.
- Pending-epoch quarantine queue and deterministic `DrainPending` in `pkg/store`.
- Finalized checkpoint backdate rejection (`ErrBeforeCheckpoint`).

## How to get to it (user POV)

Deploy `contracts/sync_acl.tolk`, grant or revoke writers by 256-bit `AuthorID`, and ingest ops signed against historical or future block sequence numbers.

## Driving it with verify.mjs

Run `GOARCH=amd64 go test -v ./pkg/store ./pkg/acl` and compile the contract with `npx --yes @ton/tolk-js@1.5.0 contracts/sync_acl.tolk`.

## Gotchas

- `Storage` in `sync_acl.tolk` keeps `latestCheckpoint` in a `Cell<Checkpoint>` ref so root cell serialization stays under TVM's 1023-bit limit.
- Mode switches via `SetMode` increment `currentEpoch` and record `modeHistory` so historical epochs keep their original mode.
