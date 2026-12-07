# amcore-hiro-ts

**`amcore-hiro-ts`** (`github.com/SyngUp/amcore-hiro-ts`) is the private, strictly zero-runtime-dependency pure-TypeScript native Apple Music core library for browsers and JS runtimes — bringing full `amcore-hiro-go` (`amdl` + `ringo`) capabilities directly into the browser without external wrapper daemons, Wasm, or business-logic proxies.

## Design Principles

1. **Zero npm runtime dependencies, zero Wasm** — Pure TypeScript synchronous AES-128/192/256 ECB/CBC (inverse T-table accelerated), SHA-1, SHA-256, HMAC, WebCrypto RFC 8446 TLS 1.3 & RSA-OAEP, and a bit-exact Pure-TS ALAC decoder (16-bit/44.1 kHz through 24-bit/192 kHz).
2. **Pure L4 forwarding relay + direct CDN data plane** — Control-plane requests run end-to-end TLS 1.3 (with X.509 & Apple Root CA verification and HTTP/1.1 Keep-Alive connection pooling) over any zero-logic Wisp v1 TCP forwarder; >99.95% of bytes (audio segments, playlists, covers, FPS certs) stream directly from Apple CDN via browser `fetch()`.
3. **Strict 4-layer DAG & subpath exports** — Import only what you need (`sideEffects: false`, enforced by `pnpm check:dag`):
   - **Layer 0**: `amcore-hiro-ts/util`, `amcore-hiro-ts/crypto`, `amcore-hiro-ts/net`, `amcore-hiro-ts/store`
   - **Layer 1**: `amcore-hiro-ts/fairplay`, `amcore-hiro-ts/account`, `amcore-hiro-ts/ampapi` (`./ampapi/library`, `./ampapi/browse`), `amcore-hiro-ts/hls`, `amcore-hiro-ts/lyrics`, `amcore-hiro-ts/mp4`
   - **Layer 2**: `amcore-hiro-ts` (root: `Manager`, `Client`, `KeyStore`, `Lease`, `Radio`), `amcore-hiro-ts/playback`, `amcore-hiro-ts/activity`
   - **Layer 3**: `amcore-hiro-ts/downloader` (AMDL progressive M4A + OPFS/File System Access + lyrics sidecars), `amcore-hiro-ts/player` (Ringo Pure-TS ALAC + WebCodecs AAC/Atmos + AudioWorklet + Sound Check + 24-band spectrum + live radio CMAF)
4. **Byte-exact parity with `amcore-hiro-go` and `ffmpeg`** — Verified against deterministic golden vectors from `../amcore-hiro-go` via `go test -overlay` (`pnpm goldens`) and bit-exact `ffmpeg` ALAC/M4A tests.

## Development

```bash
pnpm install
pnpm goldens      # generate golden vectors from ../amcore-hiro-go
pnpm check        # DAG check + typecheck + unit/parity/ffmpeg tests + ESM/d.ts build
```
