# Snapshot pinning and HTTP 402

## Sub-features

- Compacting a Yjs document into Yjs V2 plus gzip and pinning it via `POST /v1/pin`.
- Persisting `.bag` files and `index.json` across daemon restarts.
- Handling `HTTP 402` `PAYMENT-REQUIRED` challenges and `X-Payment-Session` bearer token reuse when placed behind `ton-http402-proxy`.

## How to get to it (user POV)

Call `client.pinSnapshot(payCallback)` against `http://127.0.0.1:8402` (free volunteer mode) or against `ton-http402-proxy` (`http://127.0.0.1:4020`) forwarding to `ton-syncd`.

## Driving it with verify.mjs

Run `node .cursor/skills/verify-ton-sync/scripts/verify.mjs` for volunteer pin + disk Bag + `GET /v1/snapshots/{collection}` readback. Run `GOARCH=amd64 go test -v ./pkg/snapshot` for the HTTP 402 challenge and prepaid session reuse proof.

## Gotchas

- Payloads up to 16 MiB raw expand to roughly 21.3 MiB when base64-encoded in JSON; `POST /v1/pin` must keep its body limit above `EncodedLen(16 MiB)`.
