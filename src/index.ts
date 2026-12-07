// amcore-hiro-ts root entry (Layer 2).
// Exports multi-account Manager, single-account Client, KeyStore, Lease, Radio,
// and re-exports Layer 0-1 namespaces.

export * as crypto from "./crypto/index.js";
export * as util from "./util/index.js";
export * as net from "./net/index.js";
export * as store from "./store/index.js";
export * as fairplay from "./fairplay/index.js";
export * as account from "./account/index.js";
export * as hls from "./hls/index.js";
export * as lyrics from "./lyrics/index.js";
export * as ampapi from "./ampapi/index.js";
export * as mp4 from "./mp4/index.js";

export * from "./keystore.js";
export * from "./lease.js";
export * from "./radio.js";
export * from "./client.js";
export * from "./manager.js";

export { CoreError, type CoreErrorCode, type Logger, redactHeaders, redactToken } from "./util/errors.js";
export type {
  AccountRecord,
  AdiStateJSON,
  CachedFairPlayKey,
  DeviceProfileFile,
  KeyCacheStore,
  SessionCookie,
  StateStore,
  StoreSessionFile,
} from "./store/types.js";
