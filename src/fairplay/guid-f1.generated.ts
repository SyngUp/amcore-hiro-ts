// @ts-nocheck
// Pure-TS GUID F1 digest kernel, ported from Kotone@daa2d1a kotone/_guid_f1.py.
// Generated straight-line kernels preserve the deobfuscated byte-domain algebra
// (no residual MBA or Stage 1/2 domain masks); helpers implement 8-bit Python semantics.
import { fromHex, utf8 } from "../util/bytes.js";

const K1_INIT = fromHex("9efad4bdc50e2bf2730d90997a60aa387db958b480717c5e2da8087d79f03e8fee7bf20956d4bdb84da5584bbf3829aefbb8ccd39b5dfe87f3b650a73c7dd55e");
const TBL1 = fromHex("aa55a033ff98e7f19ae04381623b1c90b2e911a8bc705be1aeaf0425d62a7d3d6742df1cd8f8d11ec9d123c7ed0e1806b61d8b0914a1e328911a9ce890e37146");
const K2_INIT = fromHex("b7692226932fcb35be34d72f2b54270ed1f207e67b4ea13ad10979bcff905825633fc6c121e4d59e81bbe5999653b2f995f89c45ad5d2e99e54475d0ee9ab166");
const TBL2 = fromHex("5ca385c65029e7915d933bce7d2a8590a4b862a73a547d0770e5413fe4df19adc9b7b83974eddbef28cbbb62aae965e78c88b17e8c7bde94fa15567f2830e9f0");
const S1_INIT = fromHex("2a17800c069b214f78174e119799ab8bd0da7180d2cff761e7ac6c3e6cfc96dd0f9654b67f6d66d267002d1f98dac2fd608e38b69865b9d2d419350856fc8f04");
const S2_INIT = fromHex("131109fcd6ee6e5ae5f876c7ce37b6031ae5055ddfa31ccca2b40e1aec33d66a405ed53fe9e80dd0cd66408e91c7ba32747a0f44e9afeff9a10b5fe3e4fd0dc1");

const xorByte = (data: Uint8Array, mask: number): Uint8Array => data.map((v) => v ^ mask);
const _K1_PLAIN = xorByte(K1_INIT, 0x54);
const _T1_PLAIN = xorByte(TBL1, 0x54);
const _S1_PLAIN = xorByte(S1_INIT, 0x54);
const _K2_PLAIN = xorByte(K2_INIT, 0x47);
const _T2_PLAIN = xorByte(TBL2, 0x47);
const _S2_PLAIN = xorByte(S2_INIT, 0x47);

function pdiv(a: number, b: number): number { return Math.floor(a / b); }
function pmod(a: number, b: number): number { return ((a % b) + b) % b; }
function pshl(a: number, b: number): number { return a * 2 ** b; }
function pshr(a: number, b: number): number { return Math.floor(a / 2 ** b); }
function pypowmod(a: number, b: number, m: number): number {
  let base = ((a % m) + m) % m;
  let e = b;
  let r = 1;
  while (e > 0) {
    if (e & 1) r = (r * base) % m;
    base = (base * base) % m;
    e = Math.floor(e / 2);
  }
  return ((r % m) + m) % m;
}

function rol8(x: number, r: number): number {
  r &= 7;
  return ((x << r) | (x >>> ((8 - r) & 7))) & 0xff;
}
function ror8(x: number, r: number): number {
  r &= 7;
  return ((x >>> r) | (x << ((8 - r) & 7))) & 0xff;
}
function _rol8(x: number, r: number): number { return rol8(x, r); }
function _ror8(x: number, r: number): number { return ror8(x, r); }
function _rol8_nz(x: number, r: number): number { return (r & 7) ? rol8(x, r & 7) : 0; }
function _ror8_nz(x: number, r: number): number { return (r & 7) ? ror8(x, r & 7) : 0; }
function _maj(a: number, b: number, c: number): number { return ((a & b) | (c & (a | b))) & 0xff; }
function _mux(sel: number, a: number, b: number): number { return ((sel & a) | (~sel & b)) & 0xff; }
function f1Cube(v: number): number { const b = v & 0xff; return (b * b * b) & 0xff; }

function f1CalcN(aidBytes: Uint8Array): number {
  let total = 0;
  for (let i = 0; i < 371; i++) total += aidBytes[i % aidBytes.length]!;
  const rem = ((5 - total) % 121 + 121) % 121;
  return 80 + rem;
}

function f1Mix1312(inp: Uint8Array, xorMask: number): Uint8Array {
  const b = new Uint8Array(328);
  const n = inp.length;
  for (let i = 0; i < 328; i++) b[i] = inp[i % n]!;
  for (let i = 0; i < 1312; i++) {
    const idx = i % 328;
    const a = rol8(b[(idx + 315) % 328]!, 3);
    const c = rol8(b[(idx + 271) % 328]!, 5);
    const d = ror8(b[(idx + 173) % 328]!, 1);
    b[idx] = ((a ^ b[idx]!) + c - d) & 0xff;
  }
  if (xorMask) for (let i = 0; i < 328; i++) b[i] = (b[i]! ^ xorMask) & 0xff;
  return b;
}

function f1AbsorbXor(out: Uint8Array, S: Uint8Array, K: Uint8Array, B: Uint8Array): void {
  const n = out.length;
  for (const arr of [S, K, B]) {
    for (let i = 0; i < arr.length; i++) out[i % n] = (out[i % n]! ^ arr[i]!) & 0xff;
  }
}

function f1Diffuse256Stage1(mIn: Uint8Array): Uint8Array {
  const n = mIn.length;
  const m = Uint8Array.from(mIn);
  for (let i = 0; i < 256; i++) {
    const j = i % n;
    const a = rol8(m[(i + n - (7 % n)) % n]!, 1);
    const b = rol8(m[(i + n - (37 % n)) % n]!, 6);
    const c = rol8(m[(i + n - (177 % n)) % n]!, 5);
    m[j] = (m[j]! ^ a ^ b ^ c) & 0xff;
  }
  return m;
}

function f1Diffuse256Stage2(out: Uint8Array): Uint8Array {
  for (let i = 0; i < 256; i++) {
    const j = i % 20;
    const c = (20 + i) >>> 0;
    const a = rol8(out[((c - 7) >>> 0) % 20]!, 1);
    const b = rol8(out[((c - 37) >>> 0) % 20]!, 6);
    const d = rol8(out[((c - 177) >>> 0) % 20]!, 5);
    out[j] = (out[j]! ^ a ^ b ^ d) & 0xff;
  }
  return out;
}

function _stage1_core(b328: Uint8Array, n_out: number, k64: Uint8Array): [Uint8Array, Uint8Array, Uint8Array, Uint8Array] {
  let B: any;
  let K: any;
  let M: any;
  let S: any;
  let c_9: any;
  let lk_0: any;
  let lk_1: any;
  let lk_10: any;
  let lk_11: any;
  let lk_12: any;
  let lk_13: any;
  let lk_14: any;
  let lk_15: any;
  let lk_16: any;
  let lk_18: any;
  let lk_19: any;
  let lk_2: any;
  let lk_20: any;
  let lk_21: any;
  let lk_22: any;
  let lk_23: any;
  let lk_24: any;
  let lk_27: any;
  let lk_29: any;
  let lk_3: any;
  let lk_30: any;
  let lk_31: any;
  let lk_32: any;
  let lk_33: any;
  let lk_34: any;
  let lk_35: any;
  let lk_36: any;
  let lk_39: any;
  let lk_4: any;
  let lk_40: any;
  let lk_41: any;
  let lk_42: any;
  let lk_43: any;
  let lk_44: any;
  let lk_45: any;
  let lk_46: any;
  let lk_47: any;
  let lk_48: any;
  let lk_49: any;
  let lk_5: any;
  let lk_6: any;
  let lk_7: any;
  let lk_8: any;
  let lk_9: any;
  let sc_0: any;
  let sc_12: any;
  let sc_15: any;
  let sc_4: any;
  let t_18: any;
  let t_24: any;
  let t_25: any;
  let t_26: any;
  let u_29: any;
  let v_15: any;
  if (((b328.length !== 328) || (k64.length !== 64) || (!((80 <= n_out) && (n_out <= 200))))) {
    throw new Error('expected b328(328B), k64(64B), n_out in [80, 200]');
  }
  B = new Uint8Array(b328);
  K = new Uint8Array(k64);
  S = new Uint8Array(_S1_PLAIN);
  M = new Uint8Array(n_out).fill(53);
  lk_0 = S[((b328[63] & 63) >>> 0)];
  B[69] = 180;
  lk_1 = K[((b328[114] & 63) >>> 0)];
  S[58] = ((((pshr(b328[92], 1) ^ (((lk_1 * 3) & 255) >>> 0)) >>> 0) ^ 97) >>> 0);
  lk_2 = S[((b328[247] & 63) >>> 0)];
  K[30] = ((k64[30] ^ (((((lk_2 * lk_2) * lk_2) * k64[40]) & 255) >>> 0)) >>> 0);
  lk_3 = _T1_PLAIN[((b328[17] & 63) >>> 0)];
  t_18 = (((((k64[34] & 207) >>> 0) ** 2) & 255) >>> 0);
  sc_0 = (((54 - t_18) & 255) >>> 0);
  lk_4 = _T1_PLAIN[((b328[235] & 63) >>> 0)];
  K[4] = (((k64[4] + _mux((((t_18 + 201) & 255) >>> 0), pdiv(k64[20], 3), 172)) & 255) >>> 0);
  t_25 = (((pdiv(lk_4, 5) + ((((((((k64[3] ^ 12) >>> 0) & ((k64[6] ^ 96) >>> 0)) >>> 0) ^ 12) >>> 0) ^ ((((((k64[3] ^ k64[6]) >>> 0) & lk_3) >>> 0) & 3) >>> 0)) >>> 0)) & 255) >>> 0);
  lk_5 = S[((t_25 & 63) >>> 0)];
  lk_6 = S[((b328[78] & 63) >>> 0)];
  v_15 = (((183 - _maj(((((k64[3] & 179) >>> 0) | 4) >>> 0), k64[42], _rol8(b328[106], 6))) & 255) >>> 0);
  lk_7 = _T1_PLAIN[((v_15 & 63) >>> 0)];
  lk_8 = K[((b328[147] & 63) >>> 0)];
  lk_9 = _T1_PLAIN[((b328[138] & 63) >>> 0)];
  K[21] = ((((lk_8 & 66) >>> 0) ^ (((lk_9 * 103) & 177) >>> 0)) >>> 0);
  lk_10 = S[((b328[92] & 63) >>> 0)];
  lk_11 = _T1_PLAIN[((b328[208] & 63) >>> 0)];
  S[60] = ((_rol8_nz(_ror8_nz(206, lk_10), lk_11) ^ 2) >>> 0);
  lk_12 = K[((b328[43] & 63) >>> 0)];
  lk_13 = S[((b328[59] & 63) >>> 0)];
  lk_14 = _T1_PLAIN[((b328[176] & 63) >>> 0)];
  S[26] = (((((((((_mux(142, lk_13, lk_14) ^ 212) >>> 0) & ((((k64[43] & ((lk_12 ^ 66) >>> 0)) >>> 0) ^ 150) >>> 0)) >>> 0) ^ 43) >>> 0) + 57) & 255) >>> 0);
  B[105] = ((((b328[105] + 192) - ((b328[44] & 11) >>> 0)) & 255) >>> 0);
  B[109] = (((b328[109] - b328[160]) & 255) >>> 0);
  S[48] = 0;
  lk_15 = K[((b328[247] & 63) >>> 0)];
  B[119] = (((b328[119] + (((b328[223] | lk_15) >>> 0) ** 3)) & 255) >>> 0);
  lk_16 = K[((b328[219] & 63) >>> 0)];
  S[21] = ((_T1_PLAIN[((lk_16 & 23) >>> 0)] ^ 155) >>> 0);
  lk_18 = K[((v_15 & 63) >>> 0)];
  S[25] = ((((((b328[176] & 244) >>> 0) - lk_18) + 2) & 255) >>> 0);
  B[248] = 73;
  lk_19 = _T1_PLAIN[((sc_0 & 63) >>> 0)];
  B[149] = ((((b328[149] + lk_19) + 1) & 255) >>> 0);
  lk_20 = _T1_PLAIN[((b328[158] & 63) >>> 0)];
  S[18] = _maj(lk_20, pshr(K[21], 1), v_15);
  lk_21 = K[((b328[120] & 63) >>> 0)];
  B[108] = ((b328[108] ^ _rol8(_maj(k64[43], lk_21, 38), 1)) >>> 0);
  lk_22 = S[((b328[168] & 63) >>> 0)];
  lk_23 = S[((v_15 & 63) >>> 0)];
  sc_4 = (((188 - _maj(((k64[32] ^ 141) >>> 0), _maj(k64[54], lk_0, 184), 114)) & 255) >>> 0);
  lk_24 = K[((b328[184] & 63) >>> 0)];
  B[180] = (((b328[180] - _mux(v_15, 194, pshr(lk_23, 1))) & 255) >>> 0);
  K[45] = ((k64[45] ^ _T1_PLAIN[((b328[32] & 63) >>> 0)]) >>> 0);
  B[222] = _T1_PLAIN[((b328[187] & 43) >>> 0)];
  S[63] = 214;
  lk_27 = _T1_PLAIN[((b328[63] & 63) >>> 0)];
  c_9 = (((98 - pshr((sc_4 ** 3), 1)) & 255) >>> 0);
  K[10] = ((((k64[10] + ((_mux(196, lk_19, lk_27) ^ ((c_9 ^ 255) >>> 0)) >>> 0)) + 1) & 255) >>> 0);
  B[177] = S[((b328[130] & 63) >>> 0)];
  u_29 = ((_maj(k64[17], ((((lk_5 & 142) >>> 0) | 17) >>> 0), (((lk_7 * lk_6) & 255) >>> 0)) ^ 117) >>> 0);
  lk_29 = _T1_PLAIN[((u_29 & 63) >>> 0)];
  K[36] = ((lk_29 ^ 255) >>> 0);
  lk_30 = _T1_PLAIN[((b328[73] & 63) >>> 0)];
  lk_31 = K[((b328[147] & 63) >>> 0)];
  S[53] = ((((((pdiv(lk_31, 5) & 12) >>> 0) + ((lk_30 & 51) >>> 0)) + 49) & 255) >>> 0);
  lk_32 = K[((b328[241] & 63) >>> 0)];
  lk_33 = _T1_PLAIN[((_maj(lk_32, sc_4, 3) & 63) >>> 0)];
  K[0] = ((((k64[0] ^ ((k64[56] & 200) >>> 0)) >>> 0) ^ ((lk_7 & 55) >>> 0)) >>> 0);
  K[62] = lk_29;
  K[20] = ((B[109] ^ k64[20]) >>> 0);
  lk_34 = K[((b328[94] & 63) >>> 0)];
  B[238] = (((_rol8(lk_34, 6) ** 3) & 255) >>> 0);
  lk_35 = K[((b328[192] & 63) >>> 0)];
  lk_36 = S[((sc_0 & 63) >>> 0)];
  S[21] = (((S[21] + _maj(B[149], k64[57], lk_36)) & 255) >>> 0);
  B[234] = ((b328[234] ^ S[((b328[46] & 63) >>> 0)]) >>> 0);
  K[27] = (((k64[27] + _maj(((pshl(lk_35, 1) & 255) >>> 0), k64[55], 66)) & 255) >>> 0);
  lk_39 = S[((b328[221] & 63) >>> 0)];
  lk_40 = K[((b328[224] & 63) >>> 0)];
  lk_41 = _T1_PLAIN[((b328[104] & 63) >>> 0)];
  sc_12 = ((lk_24 ^ 13) >>> 0);
  t_24 = _mux(k64[63], (((b328[41] + lk_41) & 255) >>> 0), sc_12);
  lk_42 = _T1_PLAIN[((b328[113] & 63) >>> 0)];
  S[31] = (((137 - _ror8(((lk_42 ^ sc_0) >>> 0), (4 + ((b328[103] & 3) >>> 0)))) & 255) >>> 0);
  lk_43 = _T1_PLAIN[((b328[12] & 63) >>> 0)];
  lk_44 = K[((b328[33] & 63) >>> 0)];
  lk_45 = _T1_PLAIN[((b328[162] & 63) >>> 0)];
  lk_46 = K[((((lk_24 & 63) >>> 0) ^ 13) >>> 0)];
  sc_15 = (((lk_43 + 140) & 255) >>> 0);
  K[31] = ((((k64[31] + ((_maj(sc_15, t_25, 112) ^ 80) >>> 0)) + 1) & 255) >>> 0);
  B[115] = ((((k64[60] & 200) >>> 0) | 23) >>> 0);
  lk_47 = K[((b328[171] & 63) >>> 0)];
  K[26] = ((((4 * K[31]) * K[31]) & 255) >>> 0);
  lk_48 = K[((((lk_24 & 63) >>> 0) ^ 13) >>> 0)];
  lk_49 = K[((b328[23] & 63) >>> 0)];
  t_26 = (((((((lk_45 * k64[31]) & 51) >>> 0) | ((((k64[7] | lk_44) >>> 0) & 200) >>> 0)) >>> 0) | (((((~k64[7]) & lk_44) >>> 0) & 4) >>> 0)) >>> 0);
  B[200] = ((b328[200] ^ _mux(k64[17], (((lk_48 * 121) & 255) >>> 0), (((lk_49 * lk_49) & 255) >>> 0))) >>> 0);
  K[5] = (((b328[81] + k64[5]) & 255) >>> 0);
  M[0] = 184;
  M[1] = (((sc_15 + 53) & 255) >>> 0);
  M[2] = 108;
  M[3] = 73;
  M[4] = (((sc_12 + 53) & 255) >>> 0);
  M[5] = (((sc_0 + 53) & 255) >>> 0);
  M[6] = (((lk_46 + 53) & 255) >>> 0);
  M[7] = (((t_25 + 53) & 255) >>> 0);
  M[8] = ((((_maj(B[238], k64[16], 24) * ((lk_47 & 179) >>> 0)) + 53) & 255) >>> 0);
  M[9] = (((c_9 + 53) & 255) >>> 0);
  M[10] = 161;
  M[11] = 237;
  M[12] = (((((lk_33 ^ 120) >>> 0) + 53) & 255) >>> 0);
  M[13] = 221;
  M[14] = 186;
  M[15] = (((pdiv(k64[55], 15) + 53) & 255) >>> 0);
  M[16] = 87;
  M[17] = 25;
  M[18] = (((((~lk_22) ** 3) + 238) & 255) >>> 0);
  M[19] = ((((((B[105] ^ sc_4) >>> 0) - _mux(57, b328[58], _maj(k64[57], lk_39, lk_40))) + 75) & 255) >>> 0);
  M[20] = (((t_26 + 53) & 255) >>> 0);
  M[21] = (((sc_4 + 53) & 255) >>> 0);
  M[22] = 84;
  M[23] = 152;
  M[24] = 166;
  M[25] = (((v_15 + 53) & 255) >>> 0);
  M[26] = 51;
  M[27] = 77;
  M[28] = 5;
  M[29] = ((((((pshr(b328[171], 1) ^ 87) >>> 0) + ((b328[171] & 174) >>> 0)) + 243) & 255) >>> 0);
  M[30] = (((187 - t_24) & 255) >>> 0);
  M[31] = (((u_29 + 53) & 255) >>> 0);
  return [new Uint8Array(B), new Uint8Array(K), new Uint8Array(S), new Uint8Array(M)];
}

function _stage2_core(b328: Uint8Array, k64: Uint8Array): [Uint8Array, Uint8Array, Uint8Array, Uint8Array] {
  let B: any;
  let K: any;
  let S: any;
  let lk_0: any;
  let lk_1: any;
  let lk_10: any;
  let lk_11: any;
  let lk_12: any;
  let lk_14: any;
  let lk_15: any;
  let lk_18: any;
  let lk_19: any;
  let lk_2: any;
  let lk_20: any;
  let lk_21: any;
  let lk_23: any;
  let lk_24: any;
  let lk_25: any;
  let lk_26: any;
  let lk_28: any;
  let lk_3: any;
  let lk_31: any;
  let lk_32: any;
  let lk_34: any;
  let lk_35: any;
  let lk_36: any;
  let lk_38: any;
  let lk_4: any;
  let lk_40: any;
  let lk_41: any;
  let lk_42: any;
  let lk_43: any;
  let lk_5: any;
  let lk_6: any;
  let lk_8: any;
  let lk_9: any;
  let out: any;
  let rot_a9: any;
  let sc_0: any;
  let sc_1: any;
  let sc_4: any;
  let sc_5: any;
  let sc_7: any;
  if (((b328.length !== 328) || (k64.length !== 64))) {
    throw new Error('expected b328(328B), k64(64B)');
  }
  B = new Uint8Array(b328);
  K = new Uint8Array(k64);
  S = new Uint8Array(_S2_PLAIN);
  lk_0 = _T2_PLAIN[((b328[250] & 63) >>> 0)];
  lk_1 = _T2_PLAIN[((lk_0 & 63) >>> 0)];
  B[233] = (((b328[233] + _mux(k64[49], lk_1, _maj(b328[249], ((k64[0] ^ 81) >>> 0), 81))) & 255) >>> 0);
  lk_2 = _T2_PLAIN[((b328[168] & 63) >>> 0)];
  lk_3 = _T2_PLAIN[((b328[38] & 63) >>> 0)];
  B[103] = ((b328[103] ^ (((((((lk_2 & 190) >>> 0) + ((pshr(lk_2, 1) ^ 95) >>> 0)) - lk_3) + 160) & 255) >>> 0)) >>> 0);
  K[58] = (((k64[58] + 153) & 255) >>> 0);
  lk_4 = K[((b328[46] & 63) >>> 0)];
  lk_5 = S[((b328[153] & 63) >>> 0)];
  lk_6 = _T2_PLAIN[((b328[151] & 63) >>> 0)];
  B[154] = ((b328[154] ^ _T2_PLAIN[(((~b328[251]) & 63) >>> 0)]) >>> 0);
  lk_8 = S[((b328[114] & 63) >>> 0)];
  B[34] = lk_8;
  K[8] = ((k64[8] ^ 66) >>> 0);
  lk_9 = S[((lk_8 & 63) >>> 0)];
  lk_10 = _T2_PLAIN[((b328[108] & 63) >>> 0)];
  K[28] = ((((k64[28] + ((_maj(k64[34], lk_10, lk_9) & 16) >>> 0)) + 175) & 255) >>> 0);
  K[61] = ((k64[23] ^ k64[61]) >>> 0);
  sc_0 = ((((((((lk_5 ^ 1) >>> 0) & ((lk_6 ^ 1) >>> 0)) >>> 0) & 17) >>> 0) ^ 25) >>> 0);
  S[49] = ((((b328[124] & sc_0) >>> 0) ^ 61) >>> 0);
  lk_11 = _T2_PLAIN[((b328[61] & 63) >>> 0)];
  B[3] = (((b328[3] - _maj(((k64[31] & 189) >>> 0), (((lk_11 * 213) & 255) >>> 0), 51)) & 255) >>> 0);
  lk_12 = K[((b328[164] & 63) >>> 0)];
  B[107] = ((((b328[107] - ((_mux(k64[31], lk_12, b328[71]) & 47) >>> 0)) - 64) & 255) >>> 0);
  B[214] = ((((((b328[111] & 93) >>> 0) ^ 162) >>> 0) ^ b328[214]) >>> 0);
  K[16] = (((k64[16] + _T2_PLAIN[sc_0]) & 255) >>> 0);
  lk_14 = S[((b328[70] & 63) >>> 0)];
  lk_15 = S[((b328[7] & 63) >>> 0)];
  K[4] = _T2_PLAIN[((b328[75] & 63) >>> 0)];
  K[40] = (((k64[40] + _ror8_nz(((((lk_14 & 173) >>> 0) ^ 66) >>> 0), ((lk_15 & 3) >>> 0))) & 255) >>> 0);
  K[35] = ((((k64[35] - ((_T2_PLAIN[((b328[111] & 63) >>> 0)] & 107) >>> 0)) + 128) & 255) >>> 0);
  lk_18 = S[((b328[202] & 63) >>> 0)];
  K[11] = (((k64[11] - ((((_mux(k64[39], ((lk_18 ^ 42) >>> 0), 103) & k64[54]) >>> 0) ^ 42) >>> 0)) & 255) >>> 0);
  sc_1 = (((((((((b328[131] & 132) >>> 0) | ((pshr(b328[131], 1) & 98) >>> 0)) >>> 0) ^ 36) >>> 0) + 230) & 255) >>> 0);
  lk_19 = S[((b328[101] & 63) >>> 0)];
  lk_20 = K[((b328[164] & 63) >>> 0)];
  K[21] = b328[102];
  lk_21 = K[((b328[83] & 63) >>> 0)];
  S[51] = (((89 - ((lk_21 & 85) >>> 0)) & 255) >>> 0);
  K[12] = (((k64[12] + S[((b328[188] & 63) >>> 0)]) & 255) >>> 0);
  B[17] = (((b328[148] + b328[17]) & 255) >>> 0);
  lk_23 = K[((b328[243] & 63) >>> 0)];
  S[6] = _rol8_nz((((k64[42] ** 3) & 255) >>> 0), pdiv(lk_23, 3));
  B[142] = ((b328[142] ^ 247) >>> 0);
  lk_24 = K[((b328[23] & 63) >>> 0)];
  B[176] = ((((b328[176] + 172) - ((lk_24 & 40) >>> 0)) & 255) >>> 0);
  B[147] = 24;
  lk_25 = _T2_PLAIN[(((((((((pshr(lk_19, 1) ^ 59) >>> 0) & ((lk_20 ^ 59) >>> 0)) >>> 0) ^ 36) >>> 0) + 54) & 63) >>> 0)];
  B[242] = 45;
  lk_26 = _T2_PLAIN[((B[103] & 63) >>> 0)];
  K[59] = ((((k64[59] + (((lk_25 * 110) & 158) >>> 0)) + 97) & 255) >>> 0);
  K[57] = ((((k64[57] + _ror8_nz(175, ((_ror8_nz(lk_26, b328[115]) & 7) >>> 0))) + 16) & 255) >>> 0);
  S[15] = ((S[((b328[151] & 63) >>> 0)] ^ 68) >>> 0);
  K[17] = (((k64[17] + 211) & 255) >>> 0);
  K[15] = (((k64[15] - (b328[173] * b328[173])) & 255) >>> 0);
  lk_28 = S[((b328[67] & 63) >>> 0)];
  B[119] = ((b328[119] ^ _T2_PLAIN[((b328[0] & 63) >>> 0)]) >>> 0);
  sc_4 = (((((((pshl(k64[42], 1) & 116) >>> 0) | ((pshl(lk_28, 1) & 138) >>> 0)) >>> 0) + 59) & 255) >>> 0);
  K[46] = ((k64[46] ^ _maj(((b328[125] & 247) >>> 0), k64[54], 206)) >>> 0);
  B[171] = 162;
  K[40] = ((K[40] ^ _T2_PLAIN[(((sc_4 + 23) & 62) >>> 0)]) >>> 0);
  lk_31 = K[(((sc_1 + 58) & 38) >>> 0)];
  K[29] = (((k64[29] + (lk_31 * 2)) & 255) >>> 0);
  lk_32 = _T2_PLAIN[((b328[51] & 63) >>> 0)];
  K[15] = (((K[15] + ((pdiv(lk_10, 3) & _mux(25, b328[61], lk_32)) >>> 0)) & 255) >>> 0);
  K[41] = (((k64[41] - k64[23]) & 255) >>> 0);
  lk_34 = K[((b328[45] & 63) >>> 0)];
  lk_35 = K[((b328[46] & 63) >>> 0)];
  K[5] = ((((lk_34 + 231) * pshr(lk_35, 1)) & 255) >>> 0);
  lk_36 = K[((b328[193] & 63) >>> 0)];
  sc_5 = ((_maj((((25 - lk_36) & 255) >>> 0), _mux(6, K[40], k64[6]), 246) ^ 61) >>> 0);
  K[36] = ((((((k64[31] & 3) >>> 0) ^ ((sc_5 & 120) >>> 0)) >>> 0) ^ 236) >>> 0);
  B[73] = (((-(pdiv(S[((b328[97] & 63) >>> 0)], 3) * 4)) & 255) >>> 0);
  S[59] = b328[32];
  lk_38 = _T2_PLAIN[((b328[100] & 63) >>> 0)];
  S[50] = (((194 - ((((((b328[248] & 1) >>> 0) ^ 104) >>> 0) & _ror8_nz(b328[29], lk_38)) >>> 0)) & 255) >>> 0);
  K[39] = ((k64[39] ^ _T2_PLAIN[((b328[229] & 63) >>> 0)]) >>> 0);
  lk_40 = S[((b328[237] & 63) >>> 0)];
  lk_41 = S[((b328[35] & 63) >>> 0)];
  B[61] = ((b328[61] ^ ((_maj(lk_40, ((lk_41 | 6) >>> 0), 24) | 96) >>> 0)) >>> 0);
  S[8] = 106;
  rot_a9 = _ror8_nz(169, pdiv(lk_4, 5));
  sc_7 = ((rot_a9 ^ 218) >>> 0);
  K[6] = (((k64[6] + (((((rot_a9 & 82) >>> 0) ^ 255) >>> 0) * 145)) & 255) >>> 0);
  lk_42 = S[((((b328[248] & 17) >>> 0) ^ 10) >>> 0)];
  lk_43 = _T2_PLAIN[((b328[120] & 63) >>> 0)];
  S[52] = (((174 - _mux(k64[23], (((lk_42 - b328[88]) & 255) >>> 0), _mux(k64[33], lk_43, b328[63]))) & 255) >>> 0);
  K[43] = ((((b328[27] & 16) >>> 0) | 192) >>> 0);
  out = new Uint8Array([(((((sc_7 - b328[6]) ** 3) + 87) & 255) >>> 0), 224, (((sc_7 + 51) & 255) >>> 0), 63, 199, (((((b328[248] & 81) >>> 0) + 127) & 255) >>> 0), 214, 177, ((((sc_1 - ((b328[226] & 27) >>> 0)) + 25) & 255) >>> 0), (((sc_4 + 198) & 255) >>> 0), (((((sc_5 ^ 106) >>> 0) - 1) & 255) >>> 0), (((sc_0 + 45) & 255) >>> 0), 152, 222, 190, 89, 193, 8, 185, 36]);
  return [new Uint8Array(B), new Uint8Array(K), new Uint8Array(S), out];
}

export function f1Digest20(androidID: string): Uint8Array {
  if (!androidID) throw new Error("kotone: android_id must be a non-empty ASCII string");
  const aidBytes = utf8(androidID);
  const N = f1CalcN(aidBytes);
  const B1 = f1Mix1312(aidBytes, 0);
  const [b1, k1, s1, mRaw] = _stage1_core(B1, N, _K1_PLAIN);
  const m = Uint8Array.from(mRaw);
  f1AbsorbXor(m, s1, k1, b1);
  const mPlain = f1Diffuse256Stage1(m);
  const B2 = f1Mix1312(mPlain, 0);
  const [b2, k2, s2, outRaw] = _stage2_core(B2, _K2_PLAIN);
  const out = Uint8Array.from(outRaw);
  f1AbsorbXor(out, s2, k2, b2);
  return f1Diffuse256Stage2(out);
}

export function f1(androidID: string): Uint8Array {
  return f1Digest20(androidID).subarray(0, 18);
}
