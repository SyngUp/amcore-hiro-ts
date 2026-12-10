# amcore-hiro-ts

> **Stability notice:** The `main` branch of this repository rapidly tracks the upstream implementation in [Hiro](https://github.com/SyngUp/Hiro) and may introduce unexpected issues or breaking changes. Please prefer tagged stable releases for production or downstream use.

`amcore-hiro-ts` is a zero-runtime-dependency, pure-TypeScript Apple Music core library for browsers and JS runtimes, bringing native playback, download, and catalog capabilities (`amcore-hiro-go`, `amdl`, and `ringo`) directly into JavaScript without external wrapper daemons, Wasm, or business-logic proxies.

Its original implementation comes from [Hiro](https://github.com/SyngUp/Hiro), from which the project also takes its name (after [Hiro Shinosawa (篠澤広)](https://bangumi.tv/character/153582)).

> **Usage notice:** This library is intended solely for accessing and saving authorized media locally within the scope of a personal, valid subscription account. Users are responsible for complying with the Apple Terms of Service and all applicable laws.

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
