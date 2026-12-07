// amcore-hiro-ts root entry (Layer 2).
// Re-exports core types and Layer 0-1 foundations; Manager / Lease / Radio expand here in M1.

export * as crypto from "./crypto/index.js";
export * as util from "./util/index.js";
export * as net from "./net/index.js";
export * as store from "./store/index.js";
export * as fairplay from "./fairplay/index.js";
export * as account from "./account/index.js";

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
