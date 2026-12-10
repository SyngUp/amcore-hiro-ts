# amcore-hiro-ts

`github.com/SyngUp/amcore-hiro-ts` is the private, **strictly zero-runtime-dependency** pure-TypeScript native Apple Music core library fusing the Hiro/Kotone protocol stack into browsers and JS runtimes — zero external wrapper daemons, zero Wasm, zero Widevine, and zero business logic in the network relay.

## Architectural Invariants

1. **Strict Zero Runtime Dependencies** (`package.json` `dependencies` must stay empty): all cryptographic primitives (`src/crypto`), TLS 1.3 (`src/net/tls13.ts` via WebCrypto), plist, FairPlay, ADI/SAP/Provisioning, HLS, lyrics, MP4, and ALAC decoding are pure TypeScript using Web standards only.
2. **Zero-Logic Forwarding Relay Only**: browser control-plane traffic tunnels end-to-end pure-TS TLS 1.3 (with full X.509 & Apple Root CA verification) over a pure L4 Wisp v1 WebSocket-to-TCP forwarder; data-plane traffic (HLS playlists, segments, covers, FPS certs) goes direct browser `fetch()` first.
3. **4-Layer Strict DAG** (enforced by `pnpm check:dag`):
   - **Layer 0**: `util`, `crypto`, `net`, `store`
   - **Layer 1**: `fairplay`, `account`, `ampapi`, `hls`, `lyrics`, `mp4`
   - **Layer 2**: `root` (`index.ts`: `Manager`, `Client`, `KeyStore`, `Lease`, `Radio`), `playback`, `activity`
   - **Layer 3**: `player`, `downloader`
4. **No DOM / Extension / Node Leakage**: Layer 0–2 must never touch `document`, `window`, `DOMParser`, `localStorage`, or `chrome.*`. Only `src/net/node-http.ts` and `src/store/node-fs.ts` may import `node:*`.
5. **SyngUp Private Confidentiality**: NEVER push to any public remote, NEVER merge into public branches, NEVER publish artifacts to public cloud. Push only to `origin` (`https://github.com/SyngUp/amcore-hiro-ts.git`).

## Verification

```bash
pnpm check        # runs check:dag + typecheck + vitest + build
pnpm goldens      # regenerates golden vectors from ../amcore-hiro-go via go test -overlay
```

If `hiro-parity` is installed in `PATH`, also run `hiro-parity` after auth, login, provisioning, storefront, or session/subscription changes.
