// Strictly zero-dependency pure-TS port of Hiro/amcore-hiro-go closed-form
// wrapper ANDROID_ID -> 20-byte V derivation (account/wrapper_v.go).

const WRAPPER_V_STATE_SIZE = 328;

const WRAPPER_TABLE_WORK = new Uint8Array([
  0xb2, 0xd6, 0xf8, 0x91, 0xe9, 0x22, 0x07, 0xde, 0x5f, 0x21, 0xbc, 0xb5, 0x56, 0x4c, 0x86, 0x14,
  0x51, 0x95, 0x74, 0x98, 0xac, 0x5d, 0x50, 0x72, 0x01, 0x84, 0x24, 0x51, 0x55, 0xdc, 0x12, 0xa3,
  0xc2, 0x57, 0xde, 0x25, 0x7a, 0xf8, 0x91, 0x94, 0x61, 0x89, 0x74, 0x67, 0x93, 0x14, 0x05, 0x82,
  0xd7, 0x94, 0xe0, 0xff, 0xb7, 0x71, 0xd2, 0xab, 0xdf, 0x9a, 0x7c, 0x8b, 0x10, 0x51, 0xf9, 0x72,
]);

const WRAPPER_TABLE_OUTPUT = new Uint8Array([
  0x3e, 0x7c, 0xb3, 0xaf, 0x22, 0xb6, 0xda, 0xc0, 0x47, 0xc1, 0xde, 0xb6, 0xba, 0x61, 0xae, 0x97,
  0xe4, 0x03, 0x8e, 0xef, 0x8a, 0x57, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x06, 0x25, 0x6d, 0xb0,
  0x72, 0xc6, 0xcf, 0xd4, 0xb4, 0xf1, 0xe0, 0x27, 0x14, 0x4a, 0xf0, 0x2c, 0x1f, 0x62, 0x43, 0x0c,
  0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x51, 0x80, 0xe5, 0xf7, 0x2b, 0x44, 0x6f,
]);

const WRAPPER_V_TABLES: readonly Uint8Array[] = [
  new Uint8Array([
    0xb2, 0xd6, 0xf8, 0x91, 0xe9, 0x22, 0x07, 0xde, 0x5f, 0x21, 0xbc, 0xb5, 0x56, 0x4c, 0x86, 0x14,
    0x51, 0x95, 0x74, 0x98, 0xac, 0x5d, 0x50, 0x72, 0x01, 0x84, 0x24, 0x51, 0x55, 0xdc, 0x12, 0xa3,
    0xc2, 0x57, 0xde, 0x25, 0x7a, 0xf8, 0x91, 0x94, 0x61, 0x89, 0x74, 0x67, 0x93, 0x14, 0x05, 0x82,
    0xd7, 0x94, 0xe0, 0xff, 0xb7, 0x71, 0xd2, 0xab, 0xdf, 0x9a, 0x7c, 0x8b, 0x10, 0x51, 0xf9, 0x72,
  ]),
  new Uint8Array([
    0x06, 0x3b, 0xac, 0x20, 0x2a, 0xb7, 0x0d, 0x63, 0x54, 0x3b, 0x62, 0x3d, 0xbb, 0xb5, 0x87, 0xa7,
    0xfc, 0xf6, 0x5d, 0xac, 0xfe, 0xe3, 0xdb, 0x4d, 0xcb, 0x80, 0x40, 0x12, 0x40, 0xd0, 0xba, 0xf1,
    0x23, 0xba, 0x78, 0x9a, 0x53, 0x41, 0x4a, 0xfe, 0x4b, 0x2c, 0x01, 0x33, 0xb4, 0xf6, 0xee, 0xd1,
    0x4c, 0xa2, 0x14, 0x9a, 0xb4, 0x49, 0x95, 0xfe, 0xf8, 0x35, 0x00, 0x24, 0x7a, 0xd0, 0xa3, 0x28,
  ]),
  new Uint8Array([
    0x86, 0x79, 0x8c, 0x1f, 0xd3, 0xb4, 0xcb, 0xdd, 0xb6, 0xcc, 0x6f, 0xad, 0x4e, 0x17, 0x30, 0xbc,
    0x9e, 0xc5, 0x3d, 0x84, 0x90, 0x5c, 0x77, 0xcd, 0x82, 0x83, 0x28, 0x09, 0xfa, 0x06, 0x51, 0x11,
    0x4b, 0x6e, 0xf3, 0x30, 0xf4, 0xd4, 0xfd, 0x32, 0xe5, 0xfd, 0x0f, 0xeb, 0xc1, 0x22, 0x34, 0x2a,
    0x9a, 0x31, 0xa7, 0x25, 0x38, 0x8d, 0xcf, 0x04, 0xbd, 0x36, 0xb0, 0xc4, 0xbc, 0xcf, 0x5d, 0x6a,
  ]),
  new Uint8Array([
    0x69, 0x32, 0x10, 0xcf, 0x65, 0xbc, 0xee, 0x24, 0x68, 0x22, 0xca, 0xd7, 0x88, 0xbb, 0x10, 0x25,
    0x31, 0x4d, 0x73, 0x2e, 0xcb, 0x61, 0x88, 0x8e, 0x85, 0xf0, 0x54, 0xc6, 0xf1, 0xe6, 0xac, 0x38,
    0xdc, 0x3e, 0x4d, 0xcc, 0x81, 0xf8, 0xea, 0xf6, 0xbd, 0xda, 0x4a, 0x73, 0x3b, 0xfc, 0x70, 0xee,
    0x19, 0x1d, 0x44, 0x87, 0x19, 0x8a, 0xe7, 0x21, 0x0b, 0xa0, 0x5f, 0x86, 0xbd, 0xc5, 0xfc, 0x05,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x22, 0xb6, 0xda, 0xc0, 0x47, 0xc1, 0xde, 0xb6, 0xba, 0x61, 0xae, 0x97,
    0xe4, 0x03, 0x8e, 0xef, 0x8a, 0x57, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x06, 0x25, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0xd4, 0xb4, 0xf1, 0xe0, 0x27, 0x14, 0x4a, 0xf0, 0x2c, 0x1f, 0x62, 0x43, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x51, 0x19, 0xe5, 0xf7, 0x2b, 0x44, 0x6f,
  ]),
  new Uint8Array([
    0xa2, 0xa4, 0x9c, 0x09, 0xdf, 0xf7, 0x77, 0x6b, 0xf0, 0x0d, 0x7f, 0xce, 0xd7, 0xbe, 0x3f, 0x92,
    0xab, 0xf0, 0x90, 0x68, 0xe6, 0x32, 0xa9, 0xd9, 0x33, 0x41, 0x97, 0xab, 0xf9, 0xc2, 0xdf, 0x7b,
    0x55, 0x67, 0xe0, 0xc6, 0xfc, 0xfd, 0x98, 0xe5, 0xd8, 0x6f, 0x55, 0x17, 0x24, 0xce, 0x4b, 0xc3,
    0x81, 0x8b, 0x96, 0x51, 0xfc, 0x36, 0xf6, 0x0c, 0x34, 0x9a, 0x66, 0xf2, 0xf1, 0x08, 0x98, 0xd4,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x00, 0xb6, 0xda, 0xc0, 0x09, 0xc1, 0xde, 0x00, 0x00, 0x61, 0xae, 0x00,
    0x00, 0xd6, 0x8e, 0xef, 0x8a, 0x00, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x00, 0x25, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0x00, 0xb4, 0xf1, 0xe0, 0x27, 0x00, 0x4a, 0xf0, 0x2c, 0x1f, 0x62, 0x00, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x00, 0x19, 0x00, 0xf7, 0xee, 0x44, 0x6f,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x00, 0xb6, 0xda, 0xc0, 0x09, 0xc1, 0xde, 0x00, 0x00, 0x61, 0xae, 0x00,
    0x00, 0xd6, 0x8e, 0xef, 0x8a, 0x00, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x00, 0x00, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0x00, 0xb4, 0xf1, 0xe0, 0x27, 0x00, 0xcd, 0xf0, 0x2c, 0x1f, 0x62, 0x00, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x00, 0x19, 0x00, 0xf7, 0xee, 0x44, 0x6f,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x00, 0xb6, 0xda, 0xc0, 0x09, 0xc1, 0xde, 0x00, 0x00, 0x61, 0xae, 0x00,
    0x00, 0xd6, 0x8e, 0xef, 0x8a, 0x00, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x00, 0x00, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0x00, 0xb4, 0xf1, 0xe0, 0x27, 0x00, 0xcd, 0xf0, 0x2c, 0x1f, 0x62, 0x00, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x00, 0x19, 0x00, 0xf7, 0xee, 0x44, 0x6f,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x00, 0x00, 0xda, 0xc0, 0x09, 0xc1, 0xde, 0x00, 0x00, 0x61, 0xae, 0x00,
    0x00, 0xd6, 0x8e, 0xef, 0x8a, 0x00, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x00, 0x00, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0x00, 0xb4, 0xf1, 0xe0, 0x27, 0x00, 0xcd, 0xf0, 0x2c, 0x1f, 0x62, 0x00, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x00, 0x19, 0x00, 0xf7, 0xee, 0x44, 0x6f,
  ]),
  new Uint8Array([
    0x3e, 0x7c, 0xb3, 0xaf, 0x22, 0xb6, 0xda, 0xc0, 0x47, 0xc1, 0xde, 0xb6, 0xba, 0x61, 0xae, 0x97,
    0xe4, 0x03, 0x8e, 0xef, 0x8a, 0x57, 0x34, 0xcb, 0xe4, 0x9c, 0x8c, 0x49, 0x06, 0x25, 0x6d, 0xb0,
    0x72, 0xc6, 0xcf, 0xd4, 0xb4, 0xf1, 0xe0, 0x27, 0x14, 0x4a, 0xf0, 0x2c, 0x1f, 0x62, 0x43, 0x0c,
    0x20, 0x0d, 0x29, 0x50, 0x38, 0x68, 0xb7, 0x2c, 0xf0, 0x51, 0x80, 0xe5, 0xf7, 0x2b, 0x44, 0x6f,
  ]),
];

const WRAPPER_MIX_FIRST_TABLE_B_INIT = new Uint8Array([
  0x06, 0x3b, 0xac, 0x20, 0x2a, 0xb7, 0x0d, 0x63, 0x54, 0x3b, 0x62, 0x3d, 0xbb, 0xb5, 0x87, 0xa7,
  0xfc, 0xf6, 0x00, 0xac, 0xfe, 0x00, 0xdb, 0x4d, 0xcb, 0x00, 0x00, 0x12, 0x40, 0xd0, 0xba, 0x00,
  0x23, 0xba, 0x78, 0x9a, 0x53, 0x41, 0x4a, 0xfe, 0x4b, 0x2c, 0x01, 0x33, 0xb4, 0xf6, 0xee, 0xd1,
  0x78, 0xa2, 0x14, 0x9a, 0xb4, 0x00, 0x95, 0xfe, 0xf8, 0x35, 0x00, 0x24, 0x00, 0xd0, 0xa3, 0xae,
]);

const WRAPPER_MIX_SECOND_TABLE_A_INIT = new Uint8Array([
  0xa2, 0xa4, 0x9c, 0x09, 0xdf, 0xf7, 0x00, 0x6b, 0xb8, 0x0d, 0x7f, 0xce, 0xd7, 0xbe, 0x3f, 0x00,
  0xab, 0xf0, 0x90, 0x68, 0xe6, 0x32, 0xa9, 0xd9, 0x33, 0x41, 0x97, 0xab, 0xf9, 0xc2, 0xdf, 0x7b,
  0x55, 0x67, 0xe0, 0xc6, 0xfc, 0xfd, 0x98, 0xe5, 0xd8, 0x6f, 0x55, 0x17, 0x24, 0xce, 0x4b, 0xc3,
  0x81, 0x00, 0x00, 0x00, 0x00, 0x36, 0xf6, 0x0c, 0x34, 0x9a, 0x66, 0x00, 0xf1, 0x08, 0x98, 0xd4,
]);

const WRAPPER_SEED_WORK_PREFIX = new Uint8Array([
  0x06, 0x00, 0xba, 0x97, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xef, 0x3b, 0x00, 0x2b, 0x08, 0x00,
  0xa5, 0x67, 0x00, 0x00, 0x00, 0x00, 0xa2, 0x00, 0xf4, 0x00, 0x81, 0x9b, 0x53, 0x00, 0x00, 0x00,
]);

const WRAPPER_SEED_OUTPUT_PREFIX = new Uint8Array([
  0x00, 0xe0, 0x00, 0x3f, 0xc7, 0x00, 0xd6, 0xb1, 0x00, 0x00,
  0x00, 0x00, 0x98, 0xde, 0xbe, 0x59, 0xc1, 0x08, 0xb9, 0x24,
]);

const MIX_SECOND_B6_LUT = new Uint8Array([39, 215, 73, 249, 231, 57, 23, 9]);

export function wrapperRotl8(v: number, s: number): number {
  const b = v & 0xff;
  const k = s & 7;
  return ((b << k) | (b >>> (8 - k))) & 0xff;
}

export function wrapperPow2(v: number): number {
  return v * v;
}

export function wrapperPow3(v: number): number {
  return v * v * v;
}

export function wrapperFloorDiv(a: number, b: number): number {
  return Math.floor(a / b);
}

function wrapperM199(a: number, b: number): number {
  const s = (b + 2) & 7;
  if (s === 0) return 97;
  const u = (a - 78) >>> 0;
  const t = ((u >>> s) ^ ((u << (8 - s)) >>> 0)) & 7;
  if (t !== 0) {
    return (wrapperRotl8(175, -t) + 97) & 255;
  }
  return 97;
}

function wrapperWorkLength(data: Uint8Array): number {
  let sumAll = 0;
  for (let i = 0; i < data.length; i++) sumAll += data[i]!;
  const sum3 = data[0]! + data[1]! + data[2]!;
  let r = (5 - 23 * sumAll - sum3) % 121;
  if (r < 0) r += 121;
  return 80 + r;
}

export function wrapperDiffuseV(stored: Uint8Array, first: boolean): Uint8Array {
  const state = new Uint8Array(stored.length);
  if (first) {
    for (let i = 0; i < stored.length; i++) state[i] = stored[i]! ^ 0x78;
  } else {
    for (let i = 0; i < stored.length; i++) state[i] = (stored[i]! + 0xb2) & 0xff;
  }
  const delays = [13, 57, 155] as const;
  for (let step = 0; step < 4 * WRAPPER_V_STATE_SIZE; step++) {
    const slot = step % WRAPPER_V_STATE_SIZE;
    let i0: number, i1: number, i2: number;
    if (first) {
      i0 = ((slot - delays[0]) % WRAPPER_V_STATE_SIZE + WRAPPER_V_STATE_SIZE) % WRAPPER_V_STATE_SIZE;
      i1 = ((slot - delays[1]) % WRAPPER_V_STATE_SIZE + WRAPPER_V_STATE_SIZE) % WRAPPER_V_STATE_SIZE;
      i2 = ((slot - delays[2]) % WRAPPER_V_STATE_SIZE + WRAPPER_V_STATE_SIZE) % WRAPPER_V_STATE_SIZE;
    } else {
      i0 = ((step - delays[0]) >>> 0) % WRAPPER_V_STATE_SIZE;
      i1 = ((step - delays[1]) >>> 0) % WRAPPER_V_STATE_SIZE;
      i2 = ((step - delays[2]) >>> 0) % WRAPPER_V_STATE_SIZE;
    }
    state[slot] =
      ((state[slot]! ^ wrapperRotl8(state[i0]!, 3)) +
        wrapperRotl8(state[i1]!, 5) -
        wrapperRotl8(state[i2]!, 7)) &
      0xff;
  }
  if (first) {
    for (let i = 0; i < state.length; i++) state[i] = state[i]! ^ 0x78;
  } else {
    for (let i = 0; i < state.length; i++) state[i] = (state[i]! + 0x4e) & 0xff;
  }
  return state;
}

export function wrapperMixFirst(stateIn: Uint8Array): [Uint8Array, Uint8Array, Uint8Array, Uint8Array] {
  const state = stateIn.slice();
  const tableA = WRAPPER_TABLE_WORK.slice();
  const tableB = WRAPPER_MIX_FIRST_TABLE_B_INIT.slice();
  const seed = new Uint8Array(26);
  const V0 = WRAPPER_V_TABLES[0]!;
  const V1 = WRAPPER_V_TABLES[1]!;
  const V2 = WRAPPER_V_TABLES[2]!;

  const mix0 = state[41]!;
  const mix1 = state[44]!;
  const mix2 = state[58]!;
  const mix3 = state[81]!;
  const mix4 = state[92]!;
  const mix5 = state[103]!;
  const mix6 = state[105]!;
  const mix7 = state[106]!;
  const mix8 = state[109]!;
  const mix9 = state[119]!;
  const mix10 = state[147]!;
  const mix11 = state[149]!;
  const mix12 = state[160]!;
  const mix13 = state[171]!;
  const mix14 = state[176]!;
  const mix15 = state[180]!;
  const mix16 = state[223]!;
  const mix17 = state[247]!;
  const mix18 = V0[(state[114]! & 63) ^ 56]!;
  const mix23 = (((mix4 & 254) >>> 1) ^ ((((253 * (mix18 ^ 120) + 127) & 255) ^ 23))) ^ 77;
  const T1 = V1.slice();
  T1[58] = mix23 & 0xff;
  const mix24 = T1[(mix17 & 63) ^ 56]!;
  const mix29 = V2[(state[235]! & 63) ^ 56]!;
  const mix32 = V2[(state[17]! & 63) ^ 56]!;
  const mix42 = (((wrapperFloorDiv(mix29 ^ 120, 5) + 232) & 255) + (mix32 & 2) + 33) & 255;
  const mix43 = T1[mix42]!;
  const mix44 = T1[(state[78]! & 63) ^ 56]!;
  const mix45 = V2[(((mix7 & 164) >>> 2) | ((mix7 & 32) >>> 1)) ^ 43]!;
  const prod4445 = ((mix44 ^ 120) * (mix45 ^ 120)) & 255;
  const mix59 = ((mix43 & prod4445 & 142) ^ (mix43 & 140) ^ (prod4445 & 244)) ^ 26;
  const mix60 = (((25 * wrapperPow3(mix24 ^ 120)) & 255) ^ 18);
  const T0 = V0.slice();
  T0[4] = 173;
  T0[30] = mix60 & 0xff;
  const mix61 = T0[(mix10 & 63) ^ 56]!;
  const mix62 = V2[(state[138]! & 63) ^ 56]!;
  const mix66 = ((mix61 & 66) ^ ((103 * (mix62 ^ 120)) & 177)) ^ 64;
  const mix67 = T1[(mix4 & 63) ^ 56]!;
  const mix71 = ((206 >>> (mix67 & 7)) ^ (206 << (-mix67 & 7))) & 255;
  const mix72 = V2[(state[208]! & 63) ^ 56]!;
  const mix78 = ((mix72 & 7) !== 0 ? wrapperRotl8(mix71, mix72 & 7) : 0) ^ 122;
  T0[21] = (mix66 & 255) ^ 120;
  const mix79 = T0[(state[43]! & 63) ^ 56]!;
  const mix80 = V2[(mix14 & 63) ^ 56]!;
  T1[60] = mix78 & 0xff;
  const mix81 = T1[(state[59]! & 63) ^ 56]!;
  const mix90 =
    ((248 -
      ((((mix79 ^ 120) & (mix80 ^ 120) & 1) |
        ((mix79 ^ 120) & (mix81 ^ 120) & 10) |
        (((mix79 ^ 120) | (mix81 ^ 120)) & 4) |
        (((mix79 ^ 120) | (mix80 ^ 120)) & 16) |
        ((mix81 ^ 120) & 128)))) &
      255) ^
    120;
  const mix93 = T0[(mix17 & 63) ^ 56]!;
  const mix103 = 155 ^ V2[(T0[(state[219]! & 63) ^ 56]! & 23) ^ 16]!;
  const mix104 = T0[(((mix7 & 164) >>> 2) | ((mix7 & 32) >>> 1)) ^ 43]!;
  const mix105 =
    ((((((mix104 ^ 120) + 137) & 255) ^ 1) + (((12 + ((mix14 ^ 120) & 244)) & 255) ^ 124) + 132) & 255) ^ 6;
  const mix107 = V2[(state[158]! & 63) ^ 56]!;
  const mix7Bits =
    ((mix7 & 4) >>> 2) | ((mix7 & 32) >>> 2) | ((mix7 & 32) >>> 1) | ((mix7 & 128) >>> 2) | ((mix7 & 2) << 6);
  const mix119 =
    40 ^
    (mix7Bits & 56) ^
    (mix107 & 171) ^
    (mix107 & mix7Bits & 185) ^
    ((mix66 >>> 1) & 83) ^
    ((mix66 >>> 1) & mix7Bits & 57) ^
    ((mix66 >>> 1) & mix107 & 127);
  T1[18] = (mix119 & 255) ^ 120;
  T1[21] = mix103 & 0xff;
  T1[25] = mix105 & 0xff;
  T1[26] = mix90 & 0xff;
  T1[48] = 120;
  const mix121 = T1[(state[168]! & 63) ^ 56]!;
  const mix128 = T1[(((mix7 & 164) >>> 2) | ((mix7 & 32) >>> 1)) ^ 43]!;
  const mix129 = T1[35]!;
  const mix138 = 108 ^ V2[(state[32]! & 63) ^ 56]!;
  const mix140 =
    ((((119 + ((mix1 ^ 120) & 11)) & 255) ^ 127) + (((255 * mix6 + 7) & 255) ^ 7) + 176) & 255 ^ 10;
  const mix141 = ((mix1 - mix6 + 1) & 3) ^ 3;
  const mix142 = mix140;
  const mix143 = V2[(state[63]! & 63) ^ 56]!;
  const mix145 = (mix143 & 59) ^ 18;
  const mix146 = ((196 - mix145) & 255) ^ 120;
  T1[63] = 174;
  const mix147 = T1[(state[130]! & 63) ^ 56]!;
  const mix148 = V2[(mix59 & 63) ^ 38]!;
  T0[10] = mix146 & 0xff;
  T0[36] = (255 - mix148) & 0xff;
  T0[45] = mix138 & 0xff;
  const mix149 = T0[(mix10 & 63) ^ 56]!;
  const mix151 = V2[(state[73]! & 63) ^ 56]!;
  const mix157 = ((((wrapperFloorDiv(mix149 ^ 120, 5) & 12) | ((mix151 ^ 120) & 51)) + 49) & 255) ^ 120;
  const mix158 = T0[(state[241]! & 63) ^ 56]!;
  const mix161 = (mix45 & 55) ^ 2;
  const mix162 = (((mix12 ^ 120) - (mix8 ^ 120) + 127) & 255) ^ 211;
  T0[0] = mix161 & 0xff;
  T0[20] = mix162 & 0xff;
  T0[62] = mix148 & 0xff;
  const mix163 = T0[(state[94]! & 63) ^ 56]!;
  const mix172 = (wrapperPow3(wrapperRotl8(mix163 ^ 120, 6)) & 255) ^ 120;
  const mix173 = mix103 ^ 120;
  T1[53] = mix157 & 0xff;
  const mix174 = T1[18]!;
  const m11p70 = ((mix11 ^ 120) + 70) & 255;
  const mix186 =
    ((mix173 + (((m11p70 & (mix174 ^ 120)) & 29) | ((m11p70 | (mix174 ^ 120)) & 226))) & 255) ^ 120;
  const mix187 = T0[(state[192]! & 63) ^ 56]!;
  const T1_1 = V1.slice();
  T1_1[18] = (mix119 & 255) ^ 120;
  T1_1[21] = mix186 & 0xff;
  T1_1[25] = mix105 & 0xff;
  T1_1[26] = mix90 & 0xff;
  T1_1[48] = 120;
  T1_1[53] = mix157 & 0xff;
  T1_1[58] = mix23 & 0xff;
  T1_1[60] = mix78 & 0xff;
  T1_1[63] = 174;
  const mix188 = T1_1[(state[46]! & 63) ^ 56]!;
  const T0_1 = V0.slice();
  T0_1[4] = 173;
  T0_1[21] = (mix66 & 255) ^ 120;
  T0_1[30] = mix60 & 0xff;
  const mix189 = T0_1[(state[184]! & 63) ^ 56]!;
  T0[27] = (((mix187 & 72) << 1) ^ 131) & 0xff;
  const mix190 = T0[(mix189 & 63) ^ 53]!;
  const mix193 = (mix2 & 57) ^ 117;
  const mix194 = T1_1[(state[221]! & 63) ^ 56]!;
  const mix195 = T0[(state[224]! & 63) ^ 56]!;
  const mix198 = ((mix194 & mix195) ^ (mix194 & 154) ^ (mix195 & 154)) ^ 120;
  const mix200 = V2[(state[104]! & 63) ^ 56]!;
  const mix204 = (mix0 + mix200) & 10;
  const mix205 = V2[(state[113]! & 63) ^ 56]!;
  const mix208 = mix205 ^ 106;
  const mix214 = V2[(state[12]! & 63) ^ 56]!;
  const m214p12 = ((mix214 ^ 120) + 12) & 255;
  const mix234 =
    ((219 - (159 ^ ((mix42 ^ 120) & 48) ^ (m214p12 & 72) ^ (m214p12 & (mix42 ^ 120) & 63))) & 255) ^ 120;
  const mix235 = V2[(state[162]! & 63) ^ 56]!;
  const mix238 = T0[(state[33]! & 63) ^ 56]!;
  T0[31] = mix234 & 0xff;
  const mix239 = T0[(mix13 & 63) ^ 56]!;
  const mix240 =
    (((mix239 & 179) ^ 48) * ((((mix163 & 4) >>> 2) | 8) | ((mix172 ^ 48) & 48))) & 255;
  const mix260 = ((4 * wrapperPow2(mix234 ^ 120)) & 255) ^ 120;
  T0[26] = mix260 & 0xff;
  const mix261 = T0[(state[23]! & 63) ^ 56]!;
  const mix263 = T0[(mix189 & 63) ^ 53]!;

  state[69] = 204;
  state[105] =
    ((((((mix1 & 11) ^ ((mix1 & 8) << 1) ^ ((mix1 & 8) << 2) ^ ((mix1 & 8) << 3) ^ ((mix1 & 8) << 4)) +
      ((255 * (mix6 ^ 120) + 120) & 255) +
      79) &
      255) ^
      7) &
      0xff);
  state[108] = (state[108]! ^ ((T0_1[(state[120]! & 63) ^ 56]! & 57) << 1) ^ 124) & 255;
  state[109] = ((((mix12 ^ 120) - (mix8 ^ 120) + 127) & 255) ^ 7) & 0xff;
  state[115] = 39;
  state[119] = ((((mix9 ^ 120) + wrapperPow3((mix16 ^ 120) | (mix93 ^ 120))) & 255) ^ 120) & 0xff;
  state[149] = ((((255 * (mix11 ^ 120) + 57) & 255) ^ 7) & 0xff);
  state[177] = mix147 & 0xff;
  const m128s = (mix128 ^ 120) >>> 1;
  const m129x = mix129 ^ 120;
  const m7x = mix7 ^ 120;
  const m7s2 = m7x >>> 2;
  state[180] =
    ((((mix15 ^ 120) -
      ((((m128s & m7s2) | (m129x & (255 ^ m7s2))) & 1) |
        (m129x & 2) |
        (m128s & 68) |
        (((m129x & m7s2) | (m128s & (255 ^ m7s2))) & 8) |
        (m128s & ((m7x & 32) >>> 1) & 16) |
        (m128s & ((m7x & 128) >>> 2) & 32) |
        (m129x & (255 ^ ((m7x & 2) << 6)) & 128))) &
      255) ^
      120) &
    0xff;
  state[200] = (state[200]! ^ (wrapperPow2(mix261 ^ 120) & 16) ^ (((mix263 ^ 120) * 121) & 237)) & 255;
  state[222] = V2[(state[187]! & 43) ^ 40]!;
  state[234] = (state[234]! ^ mix188 ^ 120) & 255;
  state[238] = (wrapperPow3(wrapperRotl8(mix163 ^ 120, 6)) & 255) ^ 120;
  state[248] = 49;

  seed[0] = ((((wrapperPow3(mix121 ^ 135) & 255) ^ 84) + 123) & 255);
  seed[1] = mix59 & 0xff;
  tableA[0] = ((mix45 & 55) ^ 2) & 0xff;
  tableA[4] = 173;
  tableA[5] = (((255 * (mix3 ^ 120) + 37) & 255) ^ 7) & 0xff;
  tableA[10] = mix146 & 0xff;
  tableA[20] = mix162 & 0xff;
  tableA[21] = (((mix61 & 66) ^ ((103 * (mix62 ^ 120)) & 177)) ^ 56) & 0xff;
  tableA[26] = mix260 & 0xff;
  tableA[27] = (((mix187 & 72) << 1) ^ 131) & 0xff;
  tableA[30] = mix60 & 0xff;
  tableA[31] = mix234 & 0xff;
  tableA[36] = (mix148 ^ 255) & 0xff;
  tableA[45] = mix138 & 0xff;
  tableA[62] = mix148 & 0xff;

  seed[2] =
    ((mix2 & 1) | (mix198 & 2) | ((((mix198 & 196) | ((mix193 ^ 12) & 60)) ^ 252) & 252)) & 0xff;
  seed[3] = ((mix13 & 174) ^ 40) & 0xff;
  seed[4] = (((mix13 & 254) >>> 1) ^ 107) & 0xff;
  seed[5] = V2[(mix158 & 9) ^ 10]!;
  seed[6] = 242;
  seed[7] = 28;
  seed[8] = 113;
  seed[9] = (44 + (mix142 << 1)) & 110;
  seed[10] = (((1 - (mix141 | (mix140 & 4))) & 7) | (((mix142 + 22) & 248) ^ 176)) & 0xff;
  seed[11] = (((mix7 & 164) >>> 2) ^ ((mix7 & 32) >>> 1) ^ ((mix7 & 2) << 6) ^ 205) & 0xff;

  tableB[18] = ((mix119 & 255) ^ 120) & 0xff;
  tableB[21] = mix186 & 0xff;
  tableB[25] = mix105 & 0xff;
  tableB[26] = mix90 & 0xff;
  tableB[31] = (((wrapperRotl8(mix208, 4 - (mix5 & 3)) + 246) & 255) ^ 7) & 0xff;
  tableB[53] = mix157 & 0xff;
  tableB[58] = mix23 & 0xff;
  tableB[60] = mix78 & 0xff;

  seed[12] = 138;
  seed[13] = 168;
  seed[14] = 3;
  seed[15] = ((mix240 & 126) << 1) & 0xff;
  seed[16] = ((((mix163 & 4) >>> 2) & mix239) | ((mix240 & 254) ^ 126)) & 0xff;
  seed[17] = (((mix32 & 2) + ((wrapperFloorDiv(mix29 ^ 120, 5) + 232) & 255) + 33) & 255);
  seed[18] = ((mix214 ^ 120) + 140) & 255;
  seed[19] = (((mix238 & 72) << 1) ^ 144) & 0xff;
  seed[20] = ((((91 * (mix235 ^ 120)) & 51) ^ 32 ^ (mix238 & 72) ^ 32)) & 0xff;
  seed[21] = mix190 & 0xff;
  seed[22] = ((mix189 & mix204 & 16) ^ (mix189 & 245) ^ (mix204 & 10) ^ 78) & 0xff;
  seed[23] = (mix189 ^ 117) & 0xff;
  seed[24] = ((((mix198 & 68) | ((mix193 ^ 12) & 60)) & 124) << 1) & 0xff;
  seed[25] = ((49 ^ (mix204 & 10) ^ (mix189 & 49) ^ (mix189 & mix204 & 16)) << 1) & 0xff;
  return [state, tableA, tableB, seed];
}

export function wrapperMixSecond(stateIn: Uint8Array): [Uint8Array, Uint8Array, Uint8Array, Uint8Array] {
  const state = stateIn.slice();
  const tableA = WRAPPER_MIX_SECOND_TABLE_A_INIT.slice();
  const tableB = WRAPPER_TABLE_OUTPUT.slice();
  const seed = new Uint8Array(26);
  const V3 = WRAPPER_V_TABLES[3]!;
  const V4 = WRAPPER_V_TABLES[4]!;
  const V5 = WRAPPER_V_TABLES[5]!;
  const V6 = WRAPPER_V_TABLES[6]!;
  const V7 = WRAPPER_V_TABLES[7]!;
  const V8 = WRAPPER_V_TABLES[8]!;
  const V9 = WRAPPER_V_TABLES[9]!;

  const mix0 = state[6]!;
  const mix1 = state[29]!;
  const mix2 = state[32]!;
  const mix3 = state[61]!;
  const mix4 = state[63]!;
  const mix5 = state[71]!;
  const mix6 = state[88]!;
  const mix7 = state[102]!;
  const mix8 = state[111]!;
  const mix9 = state[125]!;
  const mix10 = state[142]!;
  const mix11 = state[173]!;
  const mix12 = state[226]!;
  const mix13 = state[248]!;
  const mix15 = V3[((V3[(state[250]! + 50) & 63]! & 63) + 50) & 63]!;
  const mix18 = ((((state[249]! + 178) & 255) & 240) | 1) ^ 117;
  const mix21 = state[103]!;
  const mix23 = (V3[(state[168]! + 50) & 63]! + 178) & 255;
  const mix25 = V3[(state[38]! + 50) & 63]!;
  const mix30 = ((((-((mix23 & 254) >>> 1)) & 255) + mix25 + 50) & 255) ^ 49;
  const mix31 = (((((mix21 + 178) & 255) ^ mix30) ^ 78) + 78) & 255;
  const mix32 = state[46]!;
  const mix34 = wrapperFloorDiv((V4[(mix32 + 50) & 63]! + 178) & 255, 5);
  const mix40 = state[154]!;
  const mix42 = (V3[(13 - state[251]!) & 63]! + 178) & 255;
  const mix43 = V5[(state[114]! + 50) & 63]!;
  const mix44 = V3[(state[108]! + 50) & 63]!;
  const mix46 = V5[((mix43 & 63) + 50) & 63]!;
  const mix61 = 181 + (((mix44 + 178) & (mix46 + 178)) & 16);
  const mix62 = V5[(state[153]! + 50) & 63]!;
  const mix64 = state[151]!;
  const mix65 = V3[(mix64 + 50) & 63]!;
  const m62p = (mix62 + 178) & 255;
  const m65p = (mix65 + 178) & 255;
  const mix75 = ((m62p & m65p) & 31) ^ (m62p & 3) ^ (m65p & 3);
  const mix76 = ((mix62 & mix65) & 1) ^ (mix62 & 1) ^ (mix65 & 1);
  const mix77 =
    ((77 - state[124]!) & 255) | (((((mix76 & 1) ^ 7) | ((mix75 & 16) ^ 32)) & 63) ^ 192);
  const mix78 = V3[(mix3 + 50) & 63]!;
  const mix90 = state[164]!;
  const T4 = V4.slice();
  T4[8] = 9;
  T4[28] = mix61 & 0xff;
  T4[61] = 238;
  const mix91 = T4[(mix90 + 50) & 63]!;
  const mix93 = state[214]!;
  const mix97 = ((mix8 + 50) & 93) ^ 172;
  const mix98 = (((m62p & m65p) & 17) ^ (m62p & 1) ^ (m65p & 1)) ^ 24;
  const mix100 = (V3[mix98]! + 406) & 255;
  const mix101 = V3[(state[75]! + 50) & 63]!;
  const T5 = V5.slice();
  T5[49] = (mix77 + 140) & 255;
  const mix102 = T5[(state[70]! + 50) & 63]!;
  const mix107 = T5[(state[7]! + 50) & 63]!;
  const m102b = (((mix102 + 178) & 255) & 173) | 66;
  const m107s = (mix107 + 2) & 3;
  const mix113 = ((((m102b >>> m107s) ^ (m102b << ((8 - m107s) & 7))) & 255) + 20) & 255;
  const mix114 = V3[(mix8 + 50) & 63]!;
  const mix121 = ((43 + (((mix114 + 178) & 255) & 107)) & 255) ^ 127;
  const mix122 = T5[(state[202]! + 50) & 63]!;
  const m122p = (mix122 + 178) & 255;
  const mix125 = ((m122p & 73) ^ ((m122p & 73) << 1) ^ ((m122p & 1) << 2)) ^ 180;
  T4[4] = mix101 & 0xff;
  T4[11] = mix125 & 0xff;
  T4[16] = mix100 & 0xff;
  T4[21] = mix7 & 0xff;
  T4[35] = mix121 & 0xff;
  T4[40] = mix113 & 0xff;
  const mix126 = T4[(state[83]! + 50) & 63]!;
  const m126p = (mix126 + 178) & 255;
  const mix130 = ((m126p & 85) ^ ((m126p & 80) << 1)) ^ 167;
  T5[51] = mix130 & 0xff;
  const mix131 = T5[(state[188]! + 50) & 63]!;
  const mix132 = state[131]!;
  const mix136 = (34 + ((((mix132 + 178) & 255) & 196) >>> 1)) & 255;
  T4[12] = (mix131 + 108) & 255;
  const mix137 = T4[(state[243]! + 50) & 63]!;
  const m137q = wrapperFloorDiv((mix137 + 178) & 255, 3) & 7;
  const mix146 = ((m137q !== 0 ? wrapperRotl8(136, m137q) : 0) + 78) & 255;
  const mix148 = T4[(state[23]! + 50) & 63]!;
  const T4_1 = V4.slice();
  T4_1[4] = mix101 & 0xff;
  T4_1[8] = 9;
  T4_1[11] = mix125 & 0xff;
  T4_1[16] = mix100 & 0xff;
  T4_1[28] = mix61 & 0xff;
  T4_1[35] = mix121 & 0xff;
  T4_1[40] = mix113 & 0xff;
  T4_1[61] = 238;
  const mix149 = T4_1[(mix90 + 50) & 63]!;
  const T5_1 = V5.slice();
  T5_1[49] = (mix77 + 140) & 255;
  const mix150 = T5_1[(state[101]! + 50) & 63]!;
  const m149p = (mix149 + 178) & 255;
  const m150s = ((mix150 + 178) & 255) >>> 1;
  const mix160 = V3[(((((m149p | m150s) & 59) ^ 27) | (((m149p & m150s) & 4) ^ 4)) - 10) & 63]!;
  const mix161 = (((146 * mix160 + 2) & 255) ^ 30);
  const mix163 = ((mix161 & 158) + 70) & 255;
  const mix164 = (mix31 + 50) & 63;
  const mix166 = V3[mix164]! | (Number((9337954370526626438n >> BigInt(mix164)) & 1n) << 8);
  const mix167 = state[115]!;
  T5[6] = mix146 & 0xff;
  const mix177 = T5[(mix64 + 50) & 63]!;
  const mix178 = (((((-((mix177 + 178) & 255)) + 127) & 255) ^ 59) + 78) & 255;
  const mix180 = (127 * wrapperPow2(mix11) + 28 * mix11 + 211) & 255;
  const mix181 = state[119]!;
  const mix183 = (V3[(state[0]! + 50) & 63]! + 178) & 255;
  const mix189 = ((mix9 + 50) & 167) ^ 227;
  const mix190 = (((((-((mix189 + 178) & 255)) + 177) & 255) ^ 33) + 78) & 255;
  T5[15] = mix178 & 0xff;
  const mix191 = T5[(state[67]! + 50) & 63]!;
  const mix194 = (86 + ((((mix191 + 178) & 255) & 69) << 1)) & 255;
  const mix196 = (V3[mix194 & 62]! + 178) & 255;
  const mix198 = ((((mix113 + 178) & 255) ^ mix196) + 78) & 255;
  const mix199 = wrapperM199(mix166, mix167);

  const T6 = V6.slice();
  T6[4] = mix101 & 0xff;
  T6[11] = mix125 & 0xff;
  T6[12] = (mix131 + 108) & 255;
  T6[15] = mix180 & 0xff;
  T6[16] = mix100 & 0xff;
  T6[21] = mix7 & 0xff;
  T6[28] = mix61 & 0xff;
  T6[35] = mix121 & 0xff;
  T6[40] = mix198 & 0xff;
  T6[46] = mix190 & 0xff;
  T6[57] = mix199 & 0xff;
  T6[59] = mix163 & 0xff;
  const mix200 = T6[((38 + ((-mix136) & 255)) & 255) & 38]!;
  const mix207 = V3[(state[51]! + 50) & 63]!;
  const mix215 =
    (151 -
      wrapperPow2((mix11 + 178) & 255) +
      (wrapperFloorDiv((mix44 + 178) & 255, 3) &
        ((((mix3 + 178) & 255) & 25) | (((mix207 + 178) & 255) & 102)))) &
    255;

  const T7 = V7.slice();
  T7[4] = mix101 & 0xff;
  T7[11] = mix125 & 0xff;
  T7[12] = (mix131 + 108) & 255;
  T7[15] = mix215 & 0xff;
  T7[16] = mix100 & 0xff;
  T7[21] = mix7 & 0xff;
  T7[28] = mix61 & 0xff;
  T7[29] = (((mix200 & 127) << 1) + 137) & 255;
  T7[35] = mix121 & 0xff;
  T7[40] = mix198 & 0xff;
  T7[46] = mix190 & 0xff;
  T7[57] = mix199 & 0xff;
  T7[59] = mix163 & 0xff;
  const mix216 = T7[(state[45]! + 50) & 63]!;

  const T8 = V8.slice();
  T8[4] = mix101 & 0xff;
  T8[11] = mix125 & 0xff;
  T8[12] = (mix131 + 108) & 255;
  T8[15] = mix215 & 0xff;
  T8[16] = mix100 & 0xff;
  T8[21] = mix7 & 0xff;
  T8[28] = mix61 & 0xff;
  T8[29] = (((mix200 & 127) << 1) + 137) & 255;
  T8[35] = mix121 & 0xff;
  T8[40] = mix198 & 0xff;
  T8[46] = mix190 & 0xff;
  T8[57] = mix199 & 0xff;
  T8[59] = mix163 & 0xff;
  const mix217 = T8[(mix32 + 50) & 63]!;
  const mix221 = (((mix216 + 153) & 255) * (((mix217 + 178) & 255) >>> 1) + 78) & 255;

  const T9 = V9.slice();
  T9[4] = mix101 & 0xff;
  T9[5] = mix221 & 0xff;
  T9[11] = mix125 & 0xff;
  T9[12] = (mix131 + 108) & 255;
  T9[15] = mix215 & 0xff;
  T9[16] = mix100 & 0xff;
  T9[21] = mix7 & 0xff;
  T9[28] = mix61 & 0xff;
  T9[29] = (((mix200 & 127) << 1) + 137) & 255;
  T9[35] = mix121 & 0xff;
  T9[40] = mix198 & 0xff;
  T9[46] = mix190 & 0xff;
  T9[57] = mix199 & 0xff;
  T9[59] = mix163 & 0xff;
  const mix226 = T9[(state[193]! + 50) & 63]!;
  const mix236 = ((((103 - mix226) & 255) | ((mix198 + 2) & 6)) & 126) ^ 60;
  const mix237 = T5[(state[97]! + 50) & 63]!;
  const mix241 = ((V3[(state[100]! + 50) & 63]! & 7) + 2) & 7;
  const m1p = (mix1 + 178) & 255;
  const m1rot = ((m1p >>> mix241) ^ (m1p << ((8 - mix241) & 7))) & 255;
  const mix250 = (16 - ((mix13 & m1rot) & 1) - (m1rot & 104)) & 255;
  T5[50] = mix250 & 0xff;
  T5[59] = mix2 & 0xff;
  const mix251 = T5[(state[35]! + 50) & 63]!;
  const mix253 = T5[(state[237]! + 50) & 63]!;
  const m251p = (mix251 + 178) & 255;
  const m253p = (mix253 + 178) & 255;
  const mix258 = (((m251p & m253p) & 153) ^ (m251p & 24) ^ (m253p & 30)) ^ 96;
  const mix268 = (V3[(state[229]! + 50) & 63]! + 178) & 255;
  T5[8] = 184;
  const mix293 = T5[((mix13 + 178) & 17) | 10]!;
  const mix295 = ((state[27]! + 18) & 255) >>> 4;

  const m78p = (mix78 + 178) & 255;
  state[3] = (state[3]! + 205 + ((3 - m78p) & 3) + (((213 * m78p) & 16) ^ 16)) & 255;
  state[17] = (state[17]! + 178 + state[148]!) & 255;
  state[34] = mix43 & 0xff;
  state[61] = ((((mix3 + 178) & 255) ^ mix258) + 78) & 255;
  state[73] = (78 - 4 * wrapperFloorDiv((mix237 + 178) & 255, 3)) & 255;
  state[103] = mix31 & 0xff;
  state[107] = (state[107]! + 192 - (((mix5 + 178) & 255) & 13) - (((mix91 + 178) & 255) & 34)) & 255;
  state[119] = ((((mix181 + 178) & 255) ^ mix183) + 78) & 255;
  state[142] = (((255 - ((mix10 + 178) & 255)) ^ 8) + 78) & 255;
  state[147] = 102;
  state[154] = ((((mix40 + 178) & 255) ^ mix42) + 78) & 255;
  state[171] = 240;
  state[176] = (state[176]! + 172 - (((mix148 + 178) & 255) & 40)) & 255;
  state[214] = (((((mix93 + 178) & 255) ^ mix97) ^ 14) + 78) & 255;
  state[233] = (state[233]! + (((mix15 + 178) & 255) & 191) + ((255 ^ mix18) & 64)) & 255;
  state[242] = 123;

  const s0s = (mix34 + 176) & 7;
  seed[0] = ((((169 >>> s0s) ^ (169 << ((8 - s0s) & 7))) & 255) ^ 122) & 0xff;
  tableA[6] = mix146 & 0xff;
  tableA[15] = mix178 & 0xff;
  tableA[49] = (mix77 + 140) & 255;
  tableA[50] = mix250 & 0xff;
  tableA[51] = mix130 & 0xff;
  tableA[52] =
    (122 - (((mix293 - mix6) & 255) & 125) + ((mix4 & 2) | (((mix4 + 178) & 128) ^ 128))) & 255;
  tableA[59] = mix2 & 0xff;

  tableB[4] = mix101 & 0xff;
  tableB[5] = mix221 & 0xff;
  tableB[6] = MIX_SECOND_B6_LUT[(mix34 + 178) & 7]!;
  tableB[8] = 9;
  tableB[11] = mix125 & 0xff;
  tableB[12] = (mix131 + 108) & 255;
  tableB[15] = mix215 & 0xff;
  tableB[16] = mix100 & 0xff;
  tableB[17] = 214;
  tableB[21] = mix7 & 0xff;
  tableB[28] = mix61 & 0xff;
  tableB[29] = (137 + ((mix200 & 127) << 1)) & 255;
  tableB[35] = mix121 & 0xff;
  tableB[36] = (((mix236 & 120) ^ 238) + 78) & 255;
  tableB[39] = (((((-((mix268 + 178) & 255)) + 177) & 255) ^ 38) + 78) & 255;
  tableB[40] = mix198 & 0xff;
  tableB[41] = 205;
  tableB[43] = (((mix295 & 1) << 4) ^ 14) & 0xff;
  tableB[46] = mix190 & 0xff;
  tableB[57] = mix199 & 0xff;
  tableB[58] = 25;
  tableB[59] = mix163 & 0xff;
  tableB[61] = 238;

  const s0cubed = wrapperPow3((((seed[0]! ^ 32) + 206 - mix0) & 255));
  seed[15] = ((s0cubed << 1) & 247) & 0xff;
  seed[16] = (((255 - s0cubed) & 255) ^ 4) & 0xff;
  seed[17] = (251 + (((mix13 + 178) & 255) & 81)) & 255;
  seed[18] = mix236 & 0xff;
  seed[19] = mix194 & 0xff;
  seed[20] = (((2 * mix12 + 4) & 34) ^ 96) & 0xff;
  seed[21] = (((mix12 + 2) & 27) ^ 197) & 0xff;
  seed[22] = mix98 & 0xff;
  seed[23] = 50;
  seed[24] = 230;
  seed[25] = mix136 & 0xff;
  return [state, tableA, tableB, seed];
}

function wrapperSeedWork(seed: Uint8Array, out: Uint8Array): void {
  out.set(WRAPPER_SEED_WORK_PREFIX, 0);
  out[1] = (seed[18]! + 131) & 255;
  out[4] = (seed[23]! + 131) & 255;
  out[5] = ((seed[14]! ^ 17) + 131) & 255;
  out[6] = (-(seed[21]! ^ 7) + 2) & 255;
  out[7] = (seed[17]! + 131) & 255;
  out[8] = (seed[15]! + 130 + seed[16]! + 131) & 255;
  out[9] = (-seed[6]! + 227) & 255;
  out[12] = (seed[5]! + 131) & 255;
  out[15] = (seed[8]! + 131 + ((seed[7]! & 126) ^ 129)) & 255;
  out[18] = ((((seed[0]! + 5) & 255) ^ 84) + 188) & 255;
  out[19] = (seed[9]! + 69 + seed[10]! + 131 + ((-seed[2]!) & 255) + ((-seed[24]!) & 255)) & 255;
  out[20] = (seed[19]! + 56 + seed[20]! + 131) & 255;
  out[21] = (seed[12]! + 131) & 255;
  out[23] = (-(seed[13]! ^ 52) + 130) & 255;
  out[25] = (-(seed[11]! ^ 25) + 2) & 255;
  out[29] = (seed[3]! + 190 + seed[4]! + 131) & 255;
  out[30] = (324 + ((-seed[22]!) & 255) + ((-seed[25]!) & 255)) & 255;
  out[31] = (-(seed[1]! ^ 25) + 2) & 255;
}

function wrapperSeedOutput(seed: Uint8Array, out: Uint8Array): void {
  out.set(WRAPPER_SEED_OUTPUT_PREFIX, 0);
  out[0] = ((((seed[15]! + 249 + seed[16]! + seed[23]! + seed[24]! + 197) & 255) + 134) & 255);
  out[2] = ((seed[0]! ^ 32) + 179) & 255;
  out[5] = (seed[17]! + 132) & 255;
  out[8] = (((107 - seed[25]!) & 255) + 239 + ((-seed[20]!) & 255) + ((-seed[21]!) & 255)) & 255;
  out[9] = (seed[19]! + 239) & 255;
  out[10] = (-(seed[18]! ^ 20) + 254) & 255;
  out[11] = (seed[22]! + 45) & 255;
}

function wrapperTailWork(
  buf: Uint8Array,
  blockD0: Uint8Array,
  block80: Uint8Array,
  expanded: Uint8Array,
): Uint8Array {
  const n = buf.length;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (buf[i]! + 0xb2) & 0xff;
  for (const src of [block80, blockD0, expanded]) {
    for (let i = 0; i < src.length; i++) out[i % n] = out[i % n]! ^ (src[i]! ^ 0x78);
  }
  for (let i = 0; i < 256; i++) {
    const a = out[(i % n + n - (7 % n)) % n]!;
    const b = out[(i % n + n - (37 % n)) % n]!;
    const c = out[(i % n + n - (177 % n)) % n]!;
    out[i % n] = out[i % n]! ^ wrapperRotl8(a, 1) ^ wrapperRotl8(b, 6) ^ wrapperRotl8(c, 5);
  }
  for (let i = 0; i < n; i++) out[i] = (out[i]! + 0x4e) & 0xff;
  return out;
}

function wrapperTailOutput(
  buf: Uint8Array,
  blockD0: Uint8Array,
  block80: Uint8Array,
  expanded: Uint8Array,
): Uint8Array {
  const n = buf.length;
  const out = buf.slice();
  for (const src of [blockD0, block80, expanded]) {
    for (let i = 0; i < src.length; i++) out[i % n] = out[i % n]! ^ ((src[i]! + 0xb2) & 0xff);
  }
  for (let i = 0; i < 256; i++) {
    const a = out[((i - 7) >>> 0) % n]!;
    const b = out[((i - 37) >>> 0) % n]!;
    const c = out[((i - 177) >>> 0) % n]!;
    out[i % n] = out[i % n]! ^ wrapperRotl8(a, 1) ^ wrapperRotl8(b, 6) ^ wrapperRotl8(c, 5);
  }
  return out;
}

/** Derives the 20-byte wrapper container binding value V from a 16-hex-char ANDROID_ID. */
export function wrapperVFromAid(aid: string): Uint8Array {
  if (!/^[0-9a-fA-F]{16}$/.test(aid)) {
    throw new Error("aid must contain exactly 16 hexadecimal characters");
  }
  const data = new Uint8Array(16);
  for (let i = 0; i < 16; i++) data[i] = aid.charCodeAt(i);
  const length = wrapperWorkLength(data);
  const expanded = new Uint8Array(WRAPPER_V_STATE_SIZE);
  for (let i = 0; i < WRAPPER_V_STATE_SIZE; i++) expanded[i] = data[i % 16]! ^ 0x78;
  let [state, tableA, tableB, seed] = wrapperMixFirst(wrapperDiffuseV(expanded, true));
  let work: Uint8Array = new Uint8Array(length);
  work.fill(0x83);
  wrapperSeedWork(seed, work);
  work = wrapperTailWork(work, tableA, tableB, state);
  for (let i = 0; i < WRAPPER_V_STATE_SIZE; i++) expanded[i] = work[i % length]!;
  [state, tableA, tableB, seed] = wrapperMixSecond(wrapperDiffuseV(expanded, false));
  const output = new Uint8Array(20);
  output.fill(0xc5);
  wrapperSeedOutput(seed, output);
  return wrapperTailOutput(output, tableA, tableB, state);
}
