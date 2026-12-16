// Pure-TS port of Kotone options.py: SPC TLLV presets, field encoders, and stream transform.
import { concat, putU32be, putU64be, u32be, u64be } from "../util/bytes.js";
import { cryptoRandom, type RandomSource } from "../util/rng.js";
import { Tag, type SpcTllvOptions } from "./primitives.js";

export { WINDOWS_EXT_CONTEXT_MAGIC, encodeWindowsExtContextValue } from "./primitives.js";
export {
  encodeExtDeviceAuthValue,
  encodeMacosDeviceIdentityValue,
  encodeMacosDeviceIdentityFromUuid,
  decodeMacosDeviceIdentityValue,
} from "./device-auth.js";

export const SKR1_V3_VERSION_UUID = Uint8Array.from([
  0x6d, 0xe8, 0x4b, 0x4d, 0xcb, 0xe4, 0x28, 0xb1, 0xc3, 0xd5, 0xa6, 0xcc, 0x0d, 0xcf, 0xaa, 0x34,
]);
export const SKR1_V3_MAX_LEN = 256;
export const SKR1_V3_STD_LEN = 96;
export const R2_V3_MAX_LEN = 64;
export const R2_V3_STD_LEN = 21;

export const MACOS_PROTOCOL_VERSIONS_SUPPORTED = [1, 2, 4] as const;
export const MACOS_DEVICE_IDENTITY_LEN = 36;
export const MACOS_PLATFORM_EXT_LEN = 8;
export const APPLE_SILICON_CHIP_ID_LEN = 28;

export const SECURITY_LEVEL_AUDIO = 0x17d99d574eed567dn;
export const SECURITY_LEVEL_BASELINE = 0x32f0004966a5c4f8n;
export const SECURITY_LEVEL_MAIN = 0x4e7fd92421d588b4n;

export const CAPABILITIES_BASELINE = 0x5fn;
export const CAPABILITIES_MAIN = 0x7fn;

export const DEVICE_TYPE_ANDROID = 0x61f568a4799cef9bn;
export const DEVICE_TYPE_MAC = 0x358c41b1ec78f599n;
export const DEVICE_TYPE_IOS = 0x8551fd5e31f479b3n;
export const DEVICE_TYPE_TV = 0xc1500767c86c1faen;
export const DEVICE_TYPE_WINDOWS = 0xfffffffff1832ac9n;

export const KEY_FORMAT_V1_ENCRYPTED_CK = 0x58b38165af0e3d5an;
export const KEY_FORMAT_EXTENDED_ALT = 0xc548fe97476b5220n;
export const KEY_FORMAT_VIDEO_EXTENDED = 0x657f8b8da628ef83n;
export const DEFAULT_SUPPORTED_KEY_FORMATS = [
  KEY_FORMAT_V1_ENCRYPTED_CK,
  KEY_FORMAT_EXTENDED_ALT,
  KEY_FORMAT_VIDEO_EXTENDED,
] as const;
export const MACOS_SUPPORTED_KEY_FORMATS = DEFAULT_SUPPORTED_KEY_FORMATS;

export const KEY_FORMAT_V1_ENCRYPTED_CK_WINDOWS = 0xffffffffaf0e3d5an;
export const KEY_FORMAT_EXTENDED_ALT_WINDOWS = 0x00000000476b5220n;
export const KEY_FORMAT_VIDEO_EXTENDED_WINDOWS = 0xffffffffa628ef83n;
export const WINDOWS_SUPPORTED_KEY_FORMATS = [
  KEY_FORMAT_V1_ENCRYPTED_CK_WINDOWS,
  KEY_FORMAT_EXTENDED_ALT_WINDOWS,
  KEY_FORMAT_VIDEO_EXTENDED_WINDOWS,
] as const;
export const WINDOWS_PROTOCOL_VERSIONS_SUPPORTED = [1, 2, 4] as const;

export const STREAMING_INDICATOR_DEFAULT = 0xabb0256a31843974n;
export const STREAMING_INDICATOR_ALT = 0xb25e8adbee01f4d5n;
export const STREAMING_INDICATOR_AIRPLAY = STREAMING_INDICATOR_DEFAULT;
export const STREAMING_INDICATOR_AV_ADAPTER = STREAMING_INDICATOR_ALT;

export const DEFAULT_TLLV_OPTIONS: SpcTllvOptions = {
  securityLevel: SECURITY_LEVEL_MAIN,
  securityLevelKdl: 0,
  capabilities: CAPABILITIES_MAIN,
  capabilitiesHigh: 0n,
  protocolVersionUsed: 1,
  protocolVersionsSupported: [1, 2],
  supportedKeyFormats: [...DEFAULT_SUPPORTED_KEY_FORMATS],
  deviceOsVersion: 0x000f0000,
  deviceClass: 1,
};

function requireLen(value: Uint8Array, size: number, name: string): Uint8Array {
  if (value.length !== size) throw new Error(`${name} must be ${size} bytes, got ${value.length}`);
  return value;
}

export function referenceClientOptions(): SpcTllvOptions {
  return {
    securityLevel: SECURITY_LEVEL_MAIN,
    capabilities: CAPABILITIES_MAIN,
    protocolVersionUsed: 1,
    protocolVersionsSupported: [1, 2],
    supportedKeyFormats: [...DEFAULT_SUPPORTED_KEY_FORMATS],
    deviceType: DEVICE_TYPE_MAC,
    deviceOsVersion: 0x000f0000,
    deviceClass: 1,
  };
}

export function windowsClientOptions(): SpcTllvOptions {
  return {
    securityLevel: SECURITY_LEVEL_MAIN,
    securityLevelKdl: 0,
    capabilities: CAPABILITIES_MAIN,
    capabilitiesHigh: 0n,
    protocolVersionUsed: 1,
    protocolVersionsSupported: [...WINDOWS_PROTOCOL_VERSIONS_SUPPORTED],
    supportedKeyFormats: [...WINDOWS_SUPPORTED_KEY_FORMATS],
    deviceType: DEVICE_TYPE_WINDOWS,
    deviceOsVersion: 0,
    deviceClass: 1,
    windowsExtFlags: 0,
  };
}

export function windowsV3VideoOptions(opts: {
  protocolVersionUsed?: number;
  extDeviceAuth?: Uint8Array;
  deviceIdentity?: Uint8Array;
  r2V3?: Uint8Array;
  skR1V3?: Uint8Array;
  windowsExtContext?: Uint8Array;
} = {}): SpcTllvOptions {
  return {
    ...windowsClientOptions(),
    protocolVersionUsed: opts.protocolVersionUsed ?? 2,
    extDeviceAuth: opts.extDeviceAuth,
    deviceIdentity: opts.deviceIdentity,
    r2V3: opts.r2V3,
    skR1V3: opts.skR1V3,
    windowsExtContext: opts.windowsExtContext,
  };
}

export function macosClientOptions(opts: {
  main?: boolean;
  deviceOsVersion?: number;
  kextDenyListVersion?: number;
  protocolVersionUsed?: number;
  extDeviceAuth?: Uint8Array;
  deviceIdentity?: Uint8Array;
  windowsExtContext?: Uint8Array;
  macosPlatformExt?: Uint8Array;
  appleSiliconAttestation?: Uint8Array;
  appleSiliconChipId?: Uint8Array;
  r2V3?: Uint8Array;
  skR1V3?: Uint8Array;
} = {}): SpcTllvOptions {
  const main = opts.main ?? true;
  return {
    securityLevel: main ? SECURITY_LEVEL_MAIN : SECURITY_LEVEL_BASELINE,
    securityLevelKdl: 0,
    capabilities: main ? CAPABILITIES_MAIN : CAPABILITIES_BASELINE,
    capabilitiesHigh: 0n,
    protocolVersionUsed: opts.protocolVersionUsed ?? 1,
    protocolVersionsSupported: [...MACOS_PROTOCOL_VERSIONS_SUPPORTED],
    supportedKeyFormats: [...MACOS_SUPPORTED_KEY_FORMATS],
    deviceType: DEVICE_TYPE_MAC,
    deviceOsVersion: opts.deviceOsVersion ?? 0x001a0703,
    deviceClass: 1,
    kextDenyListVersion: opts.kextDenyListVersion ?? 0,
    windowsExtContext: opts.windowsExtContext,
    extDeviceAuth: opts.extDeviceAuth,
    deviceIdentity: opts.deviceIdentity,
    r2V3: opts.r2V3,
    skR1V3: opts.skR1V3,
    macosPlatformExt: opts.macosPlatformExt,
    appleSiliconAttestation: opts.appleSiliconAttestation,
    appleSiliconChipId: opts.appleSiliconChipId,
  };
}

export function macosV3VideoOptions(
  opts: Parameters<typeof macosClientOptions>[0] = {},
): SpcTllvOptions {
  return macosClientOptions({ ...opts, protocolVersionUsed: opts.protocolVersionUsed ?? 2 });
}

export function baselineOptions(): SpcTllvOptions {
  return {
    securityLevel: SECURITY_LEVEL_BASELINE,
    capabilities: CAPABILITIES_BASELINE,
    protocolVersionUsed: 1,
    protocolVersionsSupported: [1],
    supportedKeyFormats: undefined,
    deviceType: undefined,
  };
}

export function encodeSecurityLevelReport(opts: {
  securityLevel?: bigint;
  securityLevelKdl?: number;
} = {}): Uint8Array {
  const out = new Uint8Array(20);
  putU32be(out, 0, 1);
  putU32be(out, 4, 0);
  putU64be(out, 8, opts.securityLevel ?? SECURITY_LEVEL_MAIN);
  putU32be(out, 16, opts.securityLevelKdl ?? 0);
  return out;
}

export function encodeCapabilities(opts: { capabilitiesHigh?: bigint; capabilities?: bigint | bigint } = {}): Uint8Array {
  const low = typeof opts.capabilities === "bigint" ? opts.capabilities : CAPABILITIES_MAIN;
  const high = opts.capabilitiesHigh ?? 0n;
  const out = new Uint8Array(16);
  putU64be(out, 0, high);
  putU64be(out, 8, low);
  return out;
}

export function encodeProtocolVersionUsed(version: number): Uint8Array {
  if (!Number.isFinite(version) || version <= 0) {
    throw new Error(`protocol_version_used must be positive (version=${version})`);
  }
  const out = new Uint8Array(4);
  putU32be(out, 0, version >>> 0);
  return out;
}

export function encodeProtocolVersionsSupported(versions: readonly number[]): Uint8Array {
  if (!versions.length) throw new Error("protocol_versions_supported must not be empty");
  const out = new Uint8Array(4 * versions.length);
  versions.forEach((v, i) => putU32be(out, i * 4, v >>> 0));
  return out;
}

export function encodeSupportedKeyFormats(formats: readonly bigint[] | undefined): Uint8Array | null {
  if (!formats || !formats.length) return null;
  const out = new Uint8Array(12 + 8 * formats.length);
  putU32be(out, 0, 1);
  putU32be(out, 4, 0);
  putU32be(out, 8, formats.length);
  formats.forEach((t, i) => putU64be(out, 12 + i * 8, t));
  return out;
}

export function encodeDeviceInfo(opts: {
  deviceType?: bigint;
  deviceOsVersion?: number;
  deviceClass?: number;
}): Uint8Array | null {
  if (opts.deviceType === undefined) return null;
  const out = new Uint8Array(16);
  putU64be(out, 0, opts.deviceType);
  putU32be(out, 8, (opts.deviceOsVersion ?? 0) >>> 0);
  putU32be(out, 12, (opts.deviceClass ?? 1) >>> 0);
  return out;
}

export function encodeKextDenyList(version: number | undefined): Uint8Array | null {
  if (version === undefined) return null;
  const out = new Uint8Array(4);
  putU32be(out, 0, version >>> 0);
  return out;
}

export function encodeStreamingIndicator(value: bigint | undefined): Uint8Array | null {
  if (value === undefined) return null;
  const out = new Uint8Array(8);
  putU64be(out, 0, value);
  return out;
}

export function encodeWindowsExtFlags(flags: number | undefined): Uint8Array | null {
  if (flags === undefined) return null;
  const out = new Uint8Array(4);
  putU32be(out, 0, flags >>> 0);
  return out;
}

export function encodeDeviceIdentity(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  if (!value.length) throw new Error("device_identity must not be empty");
  return value;
}

export function encodeMacosPlatformExt(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  return requireLen(value, MACOS_PLATFORM_EXT_LEN, "macos_platform_ext");
}

export function encodeAppleSiliconAttestation(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  if (!value.length) throw new Error("apple_silicon_attestation must not be empty");
  return value;
}

export function encodeAppleSiliconChipId(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  return requireLen(value, APPLE_SILICON_CHIP_ID_LEN, "apple_silicon_chip_id");
}

export function encodeR2V3(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  if (value.length < 1 || value.length > R2_V3_MAX_LEN) {
    throw new Error(`r2_v3 length must be between 1 and ${R2_V3_MAX_LEN} bytes (length=${value.length})`);
  }
  return value;
}

export function encodeSkR1V3(value: Uint8Array | undefined): Uint8Array | null {
  if (!value) return null;
  if (value.length < 1 || value.length > SKR1_V3_MAX_LEN) {
    throw new Error(`sk_r1_v3 length must be between 1 and ${SKR1_V3_MAX_LEN} bytes (length=${value.length})`);
  }
  return value;
}

export function describeTllvOptions(opts: SpcTllvOptions): Record<string, unknown> {
  return {
    security_level: `0x${BigInt(opts.securityLevel ?? SECURITY_LEVEL_MAIN).toString(16)}`,
    capabilities: `0x${((BigInt(opts.capabilitiesHigh ?? 0n) << 64n) | BigInt(opts.capabilities ?? CAPABILITIES_MAIN)).toString(16)}`,
    protocol_version_used: Number(opts.protocolVersionUsed ?? 1),
    protocol_versions_supported: [...(opts.protocolVersionsSupported ?? [1, 2])].map(Number),
    supported_key_formats: opts.supportedKeyFormats
      ? [...opts.supportedKeyFormats].map((t) => `0x${BigInt(t).toString(16)}`)
      : null,
    device_type: opts.deviceType !== undefined ? `0x${BigInt(opts.deviceType).toString(16)}` : null,
    device_os_version: opts.deviceType !== undefined ? `0x${Number(opts.deviceOsVersion ?? 0).toString(16)}` : null,
    device_class: opts.deviceType !== undefined ? Number(opts.deviceClass ?? 1) : null,
    kext_deny_list_version: opts.kextDenyListVersion ?? null,
    streaming_indicator: opts.streamingIndicator !== undefined ? `0x${BigInt(opts.streamingIndicator).toString(16)}` : null,
    windows_ext_flags: opts.windowsExtFlags !== undefined ? `0x${Number(opts.windowsExtFlags).toString(16)}` : null,
    windows_ext_context_len: opts.windowsExtContext?.length ?? null,
    ext_device_auth_len: opts.extDeviceAuth?.length ?? null,
    device_identity_len: opts.deviceIdentity?.length ?? null,
    r2_v3_len: opts.r2V3?.length ?? null,
    sk_r1_v3_len: opts.skR1V3?.length ?? null,
    macos_platform_ext_len: opts.macosPlatformExt?.length ?? null,
    apple_silicon_attestation_len: opts.appleSiliconAttestation?.length ?? null,
    apple_silicon_chip_id_len: opts.appleSiliconChipId?.length ?? null,
  };
}

export interface TllvBlock {
  tag: bigint;
  total: number;
  vlen: number;
  value: Uint8Array;
  pad: Uint8Array;
}

export function parseTllvBlocks(stream: Uint8Array): TllvBlock[] {
  const blocks: TllvBlock[] = [];
  for (let off = 0; off < stream.length;) {
    if (off + 16 > stream.length) throw new Error(`truncated TLLV header at ${off}`);
    const tag = u64be(stream, off);
    const total = u32be(stream, off + 8);
    const vlen = u32be(stream, off + 12);
    if (total % 16 !== 0 || vlen > total || off + 16 + total > stream.length) {
      throw new Error(`invalid TLLV block at ${off}`);
    }
    blocks.push({
      tag,
      total,
      vlen,
      value: stream.slice(off + 16, off + 16 + vlen),
      pad: stream.slice(off + 16 + vlen, off + 16 + total),
    });
    off += 16 + total;
  }
  return blocks;
}

function packTllvBlock(tag: bigint, value: Uint8Array, rand: RandomSource, minTotal = 0): Uint8Array {
  let total = Math.max(16, Math.ceil(value.length / 16) * 16, minTotal);
  if (total % 16) total = Math.ceil(total / 16) * 16;
  if (total < value.length) throw new Error("invalid TLLV total length");
  const out = new Uint8Array(16 + total);
  putU64be(out, 0, tag);
  putU32be(out, 8, total);
  putU32be(out, 12, value.length);
  out.set(value, 16);
  out.set(rand(total - value.length), 16 + value.length);
  return out;
}

export const TAG_NAMES: Record<string, string> = {
  [Tag.SecurityLevelReport.toString()]: "SecurityLevelReport",
  [Tag.AntiReplaySeed.toString()]: "AntiReplaySeed",
  [Tag.AssetID.toString()]: "AssetID",
  [Tag.TransactionID.toString()]: "TransactionID",
  [Tag.ProtocolVersionUsed.toString()]: "ProtocolVersionUsed",
  [Tag.ProtocolVersionsSupported.toString()]: "ProtocolVersionsSupported",
  [Tag.ExtClientVersion.toString()]: "ExtClientVersion",
  [Tag.ExtDeviceAuthBlock.toString()]: "ExtDeviceAuthBlock",
  [Tag.ReturnRequest.toString()]: "ReturnRequest",
  [Tag.StreamingIndicator.toString()]: "StreamingIndicator",
  [Tag.ExtBuildCapability.toString()]: "ExtBuildCapability",
  [Tag.MediaPlaybackState.toString()]: "MediaPlaybackState",
  [Tag.ExtSessionNonce.toString()]: "ExtSessionNonce",
  [Tag.OfflineSync.toString()]: "OfflineSync",
  [Tag.ClientCapabilities.toString()]: "ClientCapabilities",
  [Tag.DeviceInfo.toString()]: "DeviceInfo",
  [Tag.SessionKeyR1Integrity.toString()]: "SessionKeyR1Integrity",
  [Tag.SessionKeyR1.toString()]: "SessionKeyR1",
  [Tag.R2.toString()]: "R2",
  [Tag.SupportedKeyFormats.toString()]: "SupportedKeyFormats",
  [Tag.KextDenyList.toString()]: "KextDenyList",
  [Tag.DeviceIdentity.toString()]: "DeviceIdentity",
  [Tag.SessionKeyR1V3.toString()]: "SessionKeyR1V3",
  [Tag.R2V3.toString()]: "R2V3",
  [Tag.WindowsExtContext.toString()]: "WindowsExtContext",
  [Tag.WindowsExtFlags.toString()]: "WindowsExtFlags",
  [Tag.MacosPlatformExt.toString()]: "MacosPlatformExt",
  [Tag.AppleSiliconAttestation.toString()]: "AppleSiliconAttestation",
  [Tag.AppleSiliconChipId.toString()]: "AppleSiliconChipId",
};

export interface TllvBlockSummary {
  index: number;
  offset: number;
  tag: bigint;
  tagHex: string;
  name: string | null;
  isSemantic: boolean;
  total: number;
  vlen: number;
  value: Uint8Array;
  pad: Uint8Array;
}

const semanticTagValues = new Set<bigint>(Object.values(Tag) as bigint[]);

export function parseTllvStream(stream: Uint8Array): TllvBlockSummary[] {
  const blocks = parseTllvBlocks(stream);
  let offset = 0;
  return blocks.map((b, index) => {
    const entry: TllvBlockSummary = {
      index,
      offset,
      tag: b.tag,
      tagHex: `0x${b.tag.toString(16)}`,
      name: TAG_NAMES[b.tag.toString()] ?? null,
      isSemantic: semanticTagValues.has(b.tag),
      total: b.total,
      vlen: b.vlen,
      value: b.value,
      pad: b.pad,
    };
    offset += 16 + b.total;
    return entry;
  });
}

export function toTllvOverrides(opts: SpcTllvOptions): Map<bigint, Uint8Array> {
  const overrides = new Map<bigint, Uint8Array>();
  overrides.set(
    Tag.SecurityLevelReport,
    encodeSecurityLevelReport({ securityLevel: opts.securityLevel, securityLevelKdl: opts.securityLevelKdl }),
  );
  overrides.set(
    Tag.ClientCapabilities,
    encodeCapabilities({ capabilities: opts.capabilities, capabilitiesHigh: opts.capabilitiesHigh }),
  );
  overrides.set(Tag.ProtocolVersionUsed, encodeProtocolVersionUsed(opts.protocolVersionUsed ?? 1));
  overrides.set(
    Tag.ProtocolVersionsSupported,
    encodeProtocolVersionsSupported(opts.protocolVersionsSupported ?? [1, 2]),
  );
  const dev = encodeDeviceInfo({
    deviceType: opts.deviceType,
    deviceOsVersion: opts.deviceOsVersion,
    deviceClass: opts.deviceClass,
  });
  if (dev) overrides.set(Tag.DeviceInfo, dev);
  const streaming = encodeStreamingIndicator(opts.streamingIndicator);
  if (streaming) overrides.set(Tag.StreamingIndicator, streaming);
  if (opts.extDeviceAuth) overrides.set(Tag.ExtDeviceAuthBlock, opts.extDeviceAuth);
  return overrides;
}

export function toTllvInsertions(opts: SpcTllvOptions): Map<bigint, Array<[bigint, Uint8Array]>> {
  const insertions = new Map<bigint, Array<[bigint, Uint8Array]>>();
  const add = (anchor: bigint, tag: bigint, value: Uint8Array | null) => {
    if (!value) return;
    const list = insertions.get(anchor) ?? [];
    list.push([tag, value]);
    insertions.set(anchor, list);
  };
  add(Tag.SecurityLevelReport, Tag.SupportedKeyFormats, encodeSupportedKeyFormats(opts.supportedKeyFormats));
  if (opts.windowsExtContext) {
    if (!opts.windowsExtContext.length) throw new Error("windows_ext_context must not be empty when configured");
    add(Tag.OfflineSync, Tag.WindowsExtContext, opts.windowsExtContext);
  }
  add(Tag.DeviceInfo, Tag.DeviceIdentity, encodeDeviceIdentity(opts.deviceIdentity));
  add(Tag.DeviceInfo, Tag.KextDenyList, encodeKextDenyList(opts.kextDenyListVersion));
  add(Tag.DeviceInfo, Tag.WindowsExtFlags, encodeWindowsExtFlags(opts.windowsExtFlags));
  add(Tag.DeviceInfo, Tag.MacosPlatformExt, encodeMacosPlatformExt(opts.macosPlatformExt));
  add(Tag.DeviceInfo, Tag.AppleSiliconAttestation, encodeAppleSiliconAttestation(opts.appleSiliconAttestation));
  add(Tag.DeviceInfo, Tag.AppleSiliconChipId, encodeAppleSiliconChipId(opts.appleSiliconChipId));
  add(Tag.R2, Tag.R2V3, encodeR2V3(opts.r2V3));
  add(Tag.R2, Tag.SessionKeyR1V3, encodeSkR1V3(opts.skR1V3));
  return insertions;
}

export function transformTllvStream(
  plaintextTllv: Uint8Array,
  opts: { options: SpcTllvOptions; rand?: RandomSource },
): Uint8Array {
  const rng = opts.rand ?? cryptoRandom;
  const blocks = parseTllvBlocks(plaintextTllv);
  const o = opts.options;
  const overrides = new Map<bigint, Uint8Array>();
  overrides.set(
    Tag.SecurityLevelReport,
    encodeSecurityLevelReport({ securityLevel: o.securityLevel, securityLevelKdl: o.securityLevelKdl }),
  );
  overrides.set(
    Tag.ClientCapabilities,
    encodeCapabilities({ capabilities: o.capabilities, capabilitiesHigh: o.capabilitiesHigh }),
  );
  overrides.set(Tag.ProtocolVersionUsed, encodeProtocolVersionUsed(o.protocolVersionUsed ?? 1));
  overrides.set(
    Tag.ProtocolVersionsSupported,
    encodeProtocolVersionsSupported(o.protocolVersionsSupported ?? [1, 2]),
  );
  const devInfo = encodeDeviceInfo({
    deviceType: o.deviceType,
    deviceOsVersion: o.deviceOsVersion,
    deviceClass: o.deviceClass,
  });
  if (devInfo) overrides.set(Tag.DeviceInfo, devInfo);
  const streaming = encodeStreamingIndicator(o.streamingIndicator);
  if (streaming) overrides.set(Tag.StreamingIndicator, streaming);
  if (o.extDeviceAuth) overrides.set(Tag.ExtDeviceAuthBlock, o.extDeviceAuth);

  const insertions = new Map<bigint, Array<[bigint, Uint8Array]>>();
  const addInsert = (anchor: bigint, tag: bigint, value: Uint8Array | null) => {
    if (!value) return;
    const list = insertions.get(anchor) ?? [];
    list.push([tag, value]);
    insertions.set(anchor, list);
  };
  addInsert(Tag.SecurityLevelReport, Tag.SupportedKeyFormats, encodeSupportedKeyFormats(o.supportedKeyFormats));
  if (o.windowsExtContext) {
    if (!o.windowsExtContext.length) throw new Error("windows_ext_context must not be empty when configured");
    addInsert(Tag.OfflineSync, Tag.WindowsExtContext, o.windowsExtContext);
  }
  addInsert(Tag.DeviceInfo, Tag.DeviceIdentity, encodeDeviceIdentity(o.deviceIdentity));
  addInsert(Tag.DeviceInfo, Tag.KextDenyList, encodeKextDenyList(o.kextDenyListVersion));
  addInsert(Tag.DeviceInfo, Tag.WindowsExtFlags, encodeWindowsExtFlags(o.windowsExtFlags));
  addInsert(Tag.DeviceInfo, Tag.MacosPlatformExt, encodeMacosPlatformExt(o.macosPlatformExt));
  addInsert(Tag.DeviceInfo, Tag.AppleSiliconAttestation, encodeAppleSiliconAttestation(o.appleSiliconAttestation));
  addInsert(Tag.DeviceInfo, Tag.AppleSiliconChipId, encodeAppleSiliconChipId(o.appleSiliconChipId));
  addInsert(Tag.R2, Tag.R2V3, encodeR2V3(o.r2V3));
  addInsert(Tag.R2, Tag.SessionKeyR1V3, encodeSkR1V3(o.skR1V3));

  const out: Uint8Array[] = [];
  const seen = new Set<bigint>();
  for (const block of blocks) {
    seen.add(block.tag);
    const override = overrides.get(block.tag);
    if (override) {
      out.push(packTllvBlock(block.tag, override, rng, block.total));
    } else {
      const b = new Uint8Array(16 + block.total);
      putU64be(b, 0, block.tag);
      putU32be(b, 8, block.total);
      putU32be(b, 12, block.vlen);
      b.set(block.value, 16);
      b.set(block.pad, 16 + block.vlen);
      out.push(b);
    }
    const ins = insertions.get(block.tag);
    if (ins) {
      for (const [itag, ival] of ins) {
        if (!seen.has(itag)) {
          out.push(packTllvBlock(itag, ival, rng));
          seen.add(itag);
        }
      }
    }
  }
  for (const [tag, val] of overrides) {
    if (!seen.has(tag)) {
      out.push(packTllvBlock(tag, val, rng));
      seen.add(tag);
    }
  }
  for (const entries of insertions.values()) {
    for (const [itag, ival] of entries) {
      if (!seen.has(itag)) {
        out.push(packTllvBlock(itag, ival, rng));
        seen.add(itag);
      }
    }
  }
  return concat(...out);
}

export const options = {
  DEFAULT_TLLV_OPTIONS,
  referenceClientOptions,
  windowsClientOptions,
  windowsV3VideoOptions,
  macosClientOptions,
  macosV3VideoOptions,
  baselineOptions,
  encodeSecurityLevelReport,
  encodeCapabilities,
  encodeProtocolVersionUsed,
  encodeProtocolVersionsSupported,
  encodeSupportedKeyFormats,
  encodeDeviceInfo,
  encodeKextDenyList,
  encodeStreamingIndicator,
  encodeWindowsExtFlags,
  encodeDeviceIdentity,
  encodeMacosPlatformExt,
  encodeAppleSiliconAttestation,
  encodeAppleSiliconChipId,
  encodeR2V3,
  encodeSkR1V3,
  describeTllvOptions,
  parseTllvBlocks,
  parseTllvStream,
  transformTllvStream,
  toTllvOverrides,
  toTllvInsertions,
};
