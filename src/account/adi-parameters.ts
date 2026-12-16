// Decoded ADI state/store algorithm parameter bundles (Hiro@e3e24da auth/parameters.py).
import { stateData } from "./adi-profile-tables.generated.js";

export interface BodyKey {
  programKey: Uint8Array;
  inputWhitening: Uint8Array;
  outputWhitening: Uint8Array;
}

export interface Schema {
  fieldMask: Uint8Array;
  outerTag: number;
  recordTags: [number, number, number, number, number, number];
}

export interface SeedCipher {
  key: Uint8Array;
  iv: Uint8Array;
}

export interface LinearMap {
  basis: Uint8Array;
}

export function applyLinearMap(map: LinearMap, value: number): number {
  let result = 0;
  for (let bit = 0; bit < 8; bit++) {
    if ((value & (1 << bit)) !== 0) result ^= map.basis[bit]!;
  }
  return result & 0xff;
}

export interface SecondaryCipher {
  key: Uint8Array;
  iv: Uint8Array;
  whitening: Uint8Array;
  outputMaps: [LinearMap, LinearMap, LinearMap, LinearMap];
}

export interface MixedKey {
  sources: Array<[number, number, number]>;
  offsets: Uint8Array;
  mappedSources: LinearMap;
}

export interface StateParameters {
  bodyKey: BodyKey;
  schema: Schema;
  seedCipher: SeedCipher;
  secondaryCipher: SecondaryCipher;
  mixedKey: MixedKey;
}

export interface StoreParameters {
  bodyKey: BodyKey;
  schema: Schema;
  seedCipher: SeedCipher;
  secondaryCipher: SecondaryCipher;
}

class Reader {
  cursor = 0;
  private readonly data: Uint8Array;
  constructor(data: Uint8Array) {
    this.data = data;
  }
  byte(): number {
    if (this.cursor >= this.data.length) throw new Error("truncated algorithm parameters");
    return this.data[this.cursor++]!;
  }
  word(): number {
    let v = 0;
    for (let i = 0; i < 4; i++) v = ((v << 8) | this.byte()) >>> 0;
    return v >>> 0;
  }
  read(size: number): Uint8Array {
    if (size > this.data.length - this.cursor) throw new Error("truncated algorithm parameters");
    const v = this.data.slice(this.cursor, this.cursor + size);
    this.cursor += size;
    return v;
  }
}

function readBodyKey(r: Reader): BodyKey {
  return { programKey: r.read(16), inputWhitening: r.read(16), outputWhitening: r.read(16) };
}
function readSchema(r: Reader): Schema {
  const fieldMask = r.read(16);
  const outerTag = r.word();
  const recordTags: Schema["recordTags"] = [r.word(), r.word(), r.word(), r.word(), r.word(), r.word()];
  return { fieldMask, outerTag, recordTags };
}
function readSecondaryCipher(r: Reader): SecondaryCipher {
  const key = r.read(16);
  const iv = r.read(16);
  const whitening = r.read(16);
  const outputMaps: LinearMap[] = [];
  for (let i = 0; i < 4; i++) outputMaps.push({ basis: r.read(8) });
  return { key, iv, whitening, outputMaps: outputMaps as SecondaryCipher["outputMaps"] };
}

function readState(): StateParameters {
  const r = new Reader(stateData);
  const bodyKey = readBodyKey(r);
  const schema = readSchema(r);
  const seedCipher: SeedCipher = { key: r.read(16), iv: r.read(16) };
  const secondaryCipher = readSecondaryCipher(r);
  const sources: Array<[number, number, number]> = [];
  for (let i = 0; i < 16; i++) sources.push([r.byte(), r.byte(), r.byte()]);
  const offsets = r.read(16);
  const mappedSources: LinearMap = { basis: r.read(8) };
  if (r.cursor !== stateData.length) {
    throw new Error(`state parameters have ${stateData.length - r.cursor} unread bytes`);
  }
  return {
    bodyKey,
    schema,
    seedCipher,
    secondaryCipher,
    mixedKey: { sources, offsets, mappedSources },
  };
}

let cachedState: StateParameters | null = null;
let cachedStore: StoreParameters | null = null;

export function stateParameters(): StateParameters {
  if (!cachedState) cachedState = readState();
  return cachedState;
}

export function storeParameters(): StoreParameters {
  if (!cachedStore) {
    const st = stateParameters();
    const r = new Reader(storeParametersData);
    const secondaryCipher = readSecondaryCipher(r);
    if (r.cursor !== storeParametersData.length) throw new Error("store parameters have unread bytes");
    cachedStore = {
      bodyKey: st.bodyKey,
      schema: st.schema,
      seedCipher: st.seedCipher,
      secondaryCipher,
    };
  }
  return cachedStore;
}

import { fromHex } from "../util/bytes.js";
// store_data is the 80-byte static block from adi/parameters.cpp:store_data.
const storeParametersData = fromHex(
  "b43501b1d226eb95621897b02ebd69cca304b22662115ce0c8412c4442306c462962e35e2962e35e" +
  "2962e35e2962e35e851f0b0dbee0a661f52f2427140fcc77135e223a70dbd6c75b017714440ca2ce",
);
