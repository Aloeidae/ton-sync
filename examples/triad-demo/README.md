# TON Triad Demo (`ton-pages` + `ton-mesh` + `ton-sync`)

This demo runs all three tools together with zero external CDNs and zero Web2 databases:

1. **`ton-pages`** audits `site/`, packs it into a deterministic TON Storage Bag, and serves it on `http://127.0.0.1:8080` with the `X-Ton-Bag-Id` header.
2. **`ton-syncd`** serves the live Merkle-DAG WebSocket bridge on `127.0.0.1:8765` and the Bag snapshot pinning API on `127.0.0.1:8402`.
3. **`ton-mesh`** exposes `127.0.0.1:8765` over a post-quantum encrypted tunnel (`X25519 + ML-KEM-768 + Ed25519 + ChaCha20-Poly1305`) on `127.0.0.1:19443` and connects a second local endpoint at `127.0.0.1:8766`.

## Run the interactive demo

```powershell
cd z:\ton-utils\ton-sync\examples\triad-demo
.\run-demo.ps1
```

Open both printed URLs side by side:
- **Alice (Direct):** `http://127.0.0.1:8080/?ws=ws://127.0.0.1:8765&pin=http://127.0.0.1:8402&user=Alice`
- **Bob (Via `ton-mesh` PQC Tunnel):** `http://127.0.0.1:8080/?ws=ws://127.0.0.1:8766&pin=http://127.0.0.1:8402&user=Bob&mesh=1`

## Run the automated smoke check

```powershell
.\run-demo.ps1 -SmokeTestOnly
```
