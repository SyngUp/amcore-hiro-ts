# amcore-hiro-ts

**`amcore-hiro-ts`** (`github.com/SyngUp/amcore-hiro-ts`) is the private, strictly zero-runtime-dependency pure-TypeScript native Apple Music core library for browsers and JS runtimes — bringing full `amcore-hiro-go` (`amdl` + `ringo`) capabilities directly into the browser without external wrapper daemons, Wasm, or business-logic proxies.

## Design Principles

1. **Zero npm runtime dependencies, zero Wasm** — Pure TypeScript synchronous AES-128-ECB/CBC (inverse T-table accelerated), SHA-1, SHA-256, HMAC, plus WebCrypto RFC 8446 TLS 1.3 & RSA-OAEP.
2. **Pure L4 forwarding relay + direct CDN data plane** — Control-plane requests run end-to-end TLS 1.3 (with X.509 & Apple Root CA verification and HTTP/1.1 Keep-Alive connection pooling) over any zero-logic Wisp v1 TCP forwarder; >99.95% of bytes (audio segments, playlists, covers) stream directly from Apple CDN via browser `fetch()`.
3. **Strict 4-layer DAG & subpath exports** — Import only what you need (`amcore-hiro-ts/crypto`, `amcore-hiro-ts/net`, `amcore-hiro-ts/store`, `amcore-hiro-ts/fairplay`, `amcore-hiro-ts/account`, etc.) with `sideEffects: false`.
4. **Byte-exact parity with `amcore-hiro-go`** — Verified against deterministic golden vectors generated from `../amcore-hiro-go` via `go test -overlay` (`pnpm goldens`).

## Development

```bash
pnpm install
pnpm goldens      # generate golden vectors from ../amcore-hiro-go
pnpm check        # DAG check + typecheck + unit & parity tests + ESM/d.ts build
```
