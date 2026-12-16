// Pure-TS port of Hiro@e3e24da hiro/auth/state_import.py (reference identity.json + adi.pb import).
import { sha1 } from "../crypto/sha1.js";
import { fromHex, fromUtf8, toHex, utf8 } from "../util/bytes.js";
import type { AdiStateJSON, DeviceProfileFile } from "../store/types.js";
import { deriveFileKeyDigest } from "./file-key.js";
import {
  PROFILE_GRANDSLAM,
  PROFILE_STORE,
  decodeBoundStateFile,
  parseStateBody,
  parseStateFile,
  stateFileProfileHash,
  validateStateBody,
  type DecodedStateBody,
} from "./state-file.js";

export const IDENTITY_NAME = "identity.json";
export const STATE_NAME = "adi.pb";
export const SUPPORTED_VERSIONS = [1, 3, 4] as const;

export interface StoreIdentity {
  version: number;
  guid: string;
  deviceId: string;
  hardwareHash: Uint8Array;
  platform: string;
  localUserHash: string;
  routingInfo: string;
}

export function deriveStoreGuid(seed: string): string {
  return toHex(sha1(utf8(`hiro:store-guid:v1:${seed}`))).slice(0, 12).toUpperCase();
}

function asObject(input: unknown): Record<string, unknown> {
  let value: unknown = input;
  if (value instanceof Uint8Array || ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    value = JSON.parse(fromUtf8(new Uint8Array(view.buffer, view.byteOffset, view.byteLength)));
  } else if (typeof value === "string") {
    value = JSON.parse(value);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("store identity must be a JSON object");
  }
  return value as Record<string, unknown>;
}

export function parseStoreIdentity(input: unknown): StoreIdentity {
  const doc = asObject(input);
  const version = doc.version;
  if (typeof version !== "number" || !(SUPPORTED_VERSIONS as readonly number[]).includes(version)) {
    throw new Error("unsupported store identity version");
  }
  const deviceId = doc.device_id;
  if (typeof deviceId !== "string" || deviceId.length !== 36) {
    throw new Error("store identity device_id must be a UUID string");
  }
  const raw = doc.hardware_hash;
  if (typeof raw !== "string") throw new Error("store identity lacks hardware_hash");
  const hardwareHash = fromHex(raw);
  if (hardwareHash.length !== 20) throw new Error("store identity hardware_hash must be 20 bytes");
  let guid: string;
  if (doc.guid === undefined || doc.guid === null) {
    guid = deriveStoreGuid(deviceId);
  } else if (typeof doc.guid !== "string" || doc.guid.length !== 12) {
    throw new Error("store identity guid must be 12 hex characters");
  } else {
    guid = doc.guid;
  }
  if (!/^[0-9a-fA-F]{12}$/.test(guid)) throw new Error("store identity guid must be 12 hex characters");
  const platform = doc.platform;
  const localUserHash = doc.local_user_hash;
  const routingInfo = doc.routing_info;
  return {
    version,
    guid: guid.toUpperCase(),
    deviceId,
    hardwareHash,
    platform: typeof platform === "string" ? platform : "",
    localUserHash: typeof localUserHash === "string" ? localUserHash : "",
    routingInfo: typeof routingInfo === "string" ? routingInfo : "",
  };
}

export interface LoadedStateDirectory {
  identity: StoreIdentity;
  state: DecodedStateBody;
  envelope: ReturnType<typeof parseStateFile>;
  digest: Uint8Array;
}

export function loadStateDirectoryFromBytes(
  identityData: Uint8Array | ArrayBufferView | string | Record<string, unknown>,
  stateFileData: Uint8Array,
  opts: { name?: string; requireStore?: boolean } = {},
): LoadedStateDirectory {
  const identity = parseStoreIdentity(identityData);
  const name = opts.name ?? STATE_NAME;
  const envelope = parseStateFile(stateFileData);
  const digest = deriveFileKeyDigest(
    identity.hardwareHash,
    envelope.prefix,
    stateFileProfileHash(name),
  );
  const body = decodeBoundStateFile(digest, stateFileData);
  const state = parseStateBody(body);
  validateStateBody(state);
  if (opts.requireStore && state.profile !== PROFILE_STORE) {
    throw new Error("state file is not a store profile");
  }
  return { identity, state, envelope, digest };
}

export function loadStateDirectory(
  identityData: Uint8Array | ArrayBufferView | string | Record<string, unknown>,
  stateFileData: Uint8Array,
  opts: { name?: string; requireStore?: boolean } = {},
): LoadedStateDirectory {
  return loadStateDirectoryFromBytes(identityData, stateFileData, opts);
}

function profileHex(profile: bigint): string {
  if (profile === PROFILE_STORE) return "0xffffffffffffffff";
  if (profile === PROFILE_GRANDSLAM) return "0xfffffffffffffffe";
  return `0x${profile.toString(16).padStart(16, "0")}`;
}

export function stateBodyToAdiStateJSON(state: DecodedStateBody): AdiStateJSON {
  let option: number | string | null = null;
  if (state.option !== null) {
    option =
      state.option <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(state.option)
        : state.option.toString();
  }
  return {
    profile: profileHex(state.profile),
    profile_data: toHex(state.profileData),
    secondary: toHex(state.secondary),
    encrypted_seed: toHex(state.encryptedSeed),
    extra_data: toHex(state.extraData),
    option,
  };
}

export function profileFromStoreIdentity(
  identity: StoreIdentity,
  state: DecodedStateBody,
  storefront: string,
): DeviceProfileFile {
  const platformName =
    identity.platform || (state.profile === PROFILE_STORE ? "store" : "grandslam");
  return {
    android_id: "",
    guid: identity.guid,
    store_guid: identity.guid,
    device_id: identity.deviceId,
    storefront,
    local_user_hash: identity.localUserHash,
    routing_info: identity.routingInfo,
    platform_name: platformName,
    state: stateBodyToAdiStateJSON(state),
  };
}

export const stateImport = {
  IDENTITY_NAME,
  STATE_NAME,
  SUPPORTED_VERSIONS,
  deriveStoreGuid,
  parseStoreIdentity,
  loadStateDirectory,
  loadStateDirectoryFromBytes,
  stateBodyToAdiStateJSON,
  profileFromStoreIdentity,
};
