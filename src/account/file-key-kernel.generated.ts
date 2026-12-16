// @ts-nocheck
// Generated straight-line file-key mutation kernel (Hiro@e3e24da hiro/auth/file_key.py).
import { FILE_KEY_FIXED_TABLE } from "./adi-profile-tables.generated.js";

const STATE_SIZE = 319;
const TABLE_SIZE = 128;

function pdiv(a: number, b: number): number { return Math.floor(a / b); }
function pmod(a: number, b: number): number { return ((a % b) + b) % b; }
function pshl(a: number, b: number): number { return a * 2 ** b; }
function pshr(a: number, b: number): number { return Math.floor(a / 2 ** b); }
function _byte(v: number): number { return v & 0xff; }
function _reduction_input(bias: number[]): Uint8Array {
  const out = new Uint8Array(16);
  out[0] = _byte(bias[7]! + bias[6]! + 0x97);
  out[1] = 0x27;
  out[2] = _byte((_rotl8(bias[12]!, 6) ^ 0x61) + 0x87);
  out[3] = _byte(bias[5]! + bias[8]! + 0xa9);
  out[4] = 0xd5;
  out[5] = 0x0f;
  out[6] = _byte((bias[1]! ^ 0x70) + 0xb9);
  out[7] = _byte((bias[2]! ^ 0xda) + 0x47);
  out[8] = _byte(bias[11]! + 3);
  out[9] = 0x25;
  out[10] = _byte(-bias[3]! + 0x0e);
  out[11] = 0x23;
  out[12] = _byte(-bias[0]! + 0xeb);
  out[13] = _byte(bias[4]! + (bias[10]! ^ 0x34) + 0x0b);
  out[14] = 0x93;
  out[15] = _byte((bias[9]! ^ 0x24) + 0xcd);
  return out;
}

function _cube(v: number): number { const b = v & 0xff; return (b * b * b) & 0xff; }
function _rotl8(v: number, s: number): number { const b = v & 0xff; const r = s & 7; return ((b << r) | (b >>> ((8 - r) & 7))) & 0xff; }
function _maj(a: number, b: number, c: number): number { return ((a & b) | (c & (a | b))) & 0xff; }
function _mux(s: number, t: number, f: number): number { return ((s & t) | ((s ^ 0xff) & f)) & 0xff; }

export function mutateFileKeyStateKernel(initial: Uint8Array, tables: Uint8Array): any[] {
  let bias_0_lookup: any;
  let bias_11_lookup: any;
  let bias_12_lookup: any;
  let bias_1_lookup: any;
  let bias_2_lookup: any;
  let bias_4_lookup: any;
  let bias_6_lookup: any;
  let bias_9_lookup: any;
  let bias_bits: any;
  let cubed_bits: any;
  let majority_bits: any;
  let out: any;
  let reduced: any;
  let scaled_lookup: any;
  let selected_bits: any;
  let shifted_bias: any;
  let shifted_bits: any;
  let shifted_constant: any;
  let shifted_table: any;
  let square_input: any;
  let src: any;
  let st: any;
  let state_249_lookup: any;
  let state_39_bias: any;
  let state_39_bits: any;
  let state_67_shift: any;
  let state_94_mask: any;
  let table_104_left: any;
  let table_104_right: any;
  let table_11_shift: any;
  let table_28_bits: any;
  let table_35_bits: any;
  let table_35_lookup: any;
  let table_38_lookup: any;
  let table_39_bits: any;
  let table_39_lookup: any;
  let table_52_left: any;
  let table_52_or: any;
  let table_52_right: any;
  let table_62_lookup: any;
  let table_75_lookup: any;
  if (((initial.length !== STATE_SIZE) || (tables.length !== TABLE_SIZE))) {
    throw new Error('file-key mutation needs a 319-byte state and 128-byte tables');
  }
  st = new Uint8Array(initial);
  src = new Uint8Array(tables);
  out = new Uint8Array(tables);
  state_94_mask = out[(((initial[52] & 63) >>> 0) + 64)];
  selected_bits = ((((((src[33] & 138) >>> 0) ^ 115) >>> 0) ^ ((out[((initial[40] & 63) >>> 0)] & 117) >>> 0)) >>> 0);
  st[94] = (((initial[94] + (-((((((((((((src[36] & selected_bits) >>> 0) & state_94_mask) >>> 0) ^ 35) >>> 0) ^ ((((src[36] & selected_bits) >>> 0) & 32) >>> 0)) >>> 0) ^ ((((src[36] & state_94_mask) >>> 0) & 88) >>> 0)) >>> 0) ^ ((selected_bits & 11) >>> 0)) >>> 0))) & 255) >>> 0);
  st[64] = ((((initial[64] ^ 34) >>> 0) ^ ((FILE_KEY_FIXED_TABLE[((initial[85] & 63) >>> 0)] & 10) >>> 0)) >>> 0);
  bias_2_lookup = out[((initial[157] & 63) >>> 0)];
  bias_6_lookup = out[((initial[104] & 63) >>> 0)];
  out[8] = 252;
  st[175] = (((initial[175] + (-initial[52])) & 255) >>> 0);
  bias_1_lookup = out[(((initial[44] & 63) >>> 0) + 64)];
  st[100] = (((initial[100] + 253) & 255) >>> 0);
  out[67] = (((out[((initial[17] & 63) >>> 0)] + src[67]) & 255) >>> 0);
  st[101] = (((initial[101] + (-pdiv(((((((src[96] & 140) >>> 0) ^ 67) >>> 0) ^ ((FILE_KEY_FIXED_TABLE[((initial[57] & 63) >>> 0)] & 115) >>> 0)) >>> 0), 3))) & 255) >>> 0);
  state_249_lookup = FILE_KEY_FIXED_TABLE[((initial[217] & 63) >>> 0)];
  st[249] = (((initial[249] + (-((((pshr(initial[7], 1) | ((((state_249_lookup & 54) >>> 0) ^ 6) >>> 0)) >>> 0) | ((((((src[79] & state_249_lookup) >>> 0) & 201) >>> 0) ^ ((src[79] & 119) >>> 0)) >>> 0)) >>> 0))) & 255) >>> 0);
  st[30] = ((initial[30] ^ 88) >>> 0);
  st[215] = _cube(((((out[((initial[241] & 63) >>> 0)] & 200) >>> 0) | ((src[64] & 55) >>> 0)) >>> 0));
  cubed_bits = _cube(((((((initial[21] ^ 115) >>> 0) & ((initial[109] ^ 115) >>> 0)) >>> 0) ^ 115) >>> 0));
  out[127] = out[(((-cubed_bits) & 63) >>> 0)];
  table_62_lookup = out[((initial[13] & 63) >>> 0)];
  out[62] = ((((pshl(((table_62_lookup & 44) >>> 0), ((_cube(initial[146]) & 7) >>> 0)) & 255) >>> 0) ^ pshr(((table_62_lookup & 44) >>> 0), (((-_cube(initial[146])) & 7) >>> 0))) >>> 0);
  table_11_shift = out[(((initial[220] & 63) >>> 0) + 64)];
  majority_bits = _maj(src[74], initial[131], src[81]);
  out[11] = (((src[11] + ((pshl(majority_bits, (((-table_11_shift) & 7) >>> 0)) ^ pshr(majority_bits, ((table_11_shift & 7) >>> 0))) >>> 0)) & 255) >>> 0);
  state_67_shift = out[(((initial[27] & 63) >>> 0) + 64)];
  st[67] = (((initial[67] + (-((pshl(pshr(initial[10], 1), (((-(state_67_shift * state_67_shift)) & 7) >>> 0)) ^ pshr(pshr(initial[10], 1), (((state_67_shift * state_67_shift) & 5) >>> 0))) >>> 0))) & 255) >>> 0);
  st[195] = (((initial[195] + ((((FILE_KEY_FIXED_TABLE[((initial[136] & 63) >>> 0)] & 172) >>> 0) ^ 22) >>> 0)) & 255) >>> 0);
  bias_4_lookup = out[((initial[182] & 63) >>> 0)];
  table_104_left = out[((initial[196] & 63) >>> 0)];
  table_104_right = out[(((initial[21] & 63) >>> 0) + 64)];
  out[104] = (((src[104] + (out[(((initial[127] & 63) >>> 0) + 64)] + (-_maj(table_104_left, table_104_right, 73)))) & 255) >>> 0);
  out[50] = ((((((initial[140] & out[(((initial[65] & 63) >>> 0) + 64)]) >>> 0) & 2) >>> 0) ^ ((initial[140] & 36) >>> 0)) >>> 0);
  st[151] = 0;
  out[2] = pdiv(((((initial[134] & 137) >>> 0) | 116) >>> 0), 5);
  out[11] = (((out[11] + ((((pdiv(src[20], 3) & 77) >>> 0) ^ (((((out[((initial[39] & 63) >>> 0)] ^ 64) >>> 0) + 50) & 50) >>> 0)) >>> 0)) & 255) >>> 0);
  st[237] = (((initial[237] + ((FILE_KEY_FIXED_TABLE[((initial[201] & 63) >>> 0)] ^ 184) >>> 0)) & 255) >>> 0);
  bias_0_lookup = out[(((initial[120] & 63) >>> 0) + 64)];
  out[16] = (((src[16] + (((((initial[208] + 43) & ((out[8] ^ 255) >>> 0)) >>> 0) | ((out[8] & pshr(out[(((bias_4_lookup + 13) & 63) >>> 0)], 1)) >>> 0)) >>> 0)) & 255) >>> 0);
  table_75_lookup = out[(((initial[162] & 63) >>> 0) + 64)];
  out[75] = ((src[75] ^ pshr(((((((src[4] ^ 127) >>> 0) & ((table_75_lookup ^ 127) >>> 0)) >>> 0) ^ 126) >>> 0), 1)) >>> 0);
  out[37] = (((((((out[((initial[65] & 63) >>> 0)] + 49) & 255) >>> 0) ^ 49) >>> 0) ^ ((src[37] ^ 35) >>> 0)) >>> 0);
  out[117] = ((((-initial[103]) + src[117]) & 255) >>> 0);
  st[227] = (((initial[227] + (out[(((initial[173] & 63) >>> 0) + 64)] * 254)) & 255) >>> 0);
  scaled_lookup = pdiv(((FILE_KEY_FIXED_TABLE[((initial[56] & 63) >>> 0)] ^ 161) >>> 0), 3);
  out[64] = ((out[(((scaled_lookup & 63) >>> 0) + 64)] ^ src[64]) >>> 0);
  out[31] = (((src[31] + (-(initial[26] * initial[26]))) & 255) >>> 0);
  table_39_lookup = out[((initial[136] & 63) >>> 0)];
  table_39_bits = _maj(src[66], src[59], table_39_lookup);
  out[39] = ((((((pshr(src[55], 1) & table_39_bits) >>> 0) | ((pshr(src[55], 1) & 61) >>> 0)) >>> 0) | ((table_39_bits & 189) >>> 0)) >>> 0);
  shifted_bits = ((((((initial[92] ^ 138) >>> 0) & ((src[103] ^ 255) >>> 0)) >>> 0) ^ 138) >>> 0);
  out[76] = (((src[76] + (-((pshl(shifted_bits, ((pdiv(initial[155], 5) & 7) >>> 0)) ^ pshr(shifted_bits, (((-pdiv(initial[155], 5)) & 7) >>> 0))) >>> 0))) & 255) >>> 0);
  out[26] = ((src[26] ^ 253) >>> 0);
  out[24] = (((src[24] + (((src[47] * src[47]) * 83) + (src[47] * 128))) & 255) >>> 0);
  bias_11_lookup = out[((initial[116] & 63) >>> 0)];
  st[96] = ((((out[(((initial[85] & 63) >>> 0) + 64)] * 254) + 255) & 255) >>> 0);
  state_39_bits = ((pshr(initial[39], 1) & 51) >>> 0);
  out[54] = ((((((out[(((state_39_bits + 38) & 63) >>> 0)] & FILE_KEY_FIXED_TABLE[((initial[33] & 63) >>> 0)]) >>> 0) ^ src[54]) >>> 0) ^ ((out[(((state_39_bits + 38) & 63) >>> 0)] & 71) >>> 0)) >>> 0);
  table_52_left = out[(((initial[239] & 63) >>> 0) + 64)];
  bias_9_lookup = out[(((initial[105] & 63) >>> 0) + 64)];
  out[122] = ((((initial[142] & 128) >>> 0) | ((_mux(src[35], initial[221], src[20]) & 127) >>> 0)) >>> 0);
  st[44] = ((initial[44] ^ (((pdiv(out[((initial[171] & 63) >>> 0)], 5) + initial[24]) & 255) >>> 0)) >>> 0);
  out[104] = ((((pshr(initial[137], 1) & 95) >>> 0) ^ ((((src[10] & 32) >>> 0) ^ out[104]) >>> 0)) >>> 0);
  out[25] = ((src[25] ^ (((((((st[67] & 79) >>> 0) | 32) >>> 0) * 3) & 255) >>> 0)) >>> 0);
  out[51] = 181;
  out[100] = ((src[100] ^ 189) >>> 0);
  st[188] = (((((src[81] & 161) >>> 0) + (initial[188] + ((((out[((initial[37] & 63) >>> 0)] & 94) >>> 0) ^ 14) >>> 0))) & 255) >>> 0);
  table_38_lookup = FILE_KEY_FIXED_TABLE[((initial[193] & 63) >>> 0)];
  out[38] = (((src[38] + (-_maj(initial[61], src[84], ((table_38_lookup ^ 71) >>> 0)))) & 255) >>> 0);
  table_52_right = out[((initial[159] & 63) >>> 0)];
  table_52_or = ((initial[148] | table_52_left) >>> 0);
  out[52] = ((src[52] ^ ((((32 | ((((table_52_or | table_52_right) >>> 0) & 2) >>> 0)) >>> 0) | ((table_52_right & ((((((table_52_or ^ 255) >>> 0) & 4) >>> 0) | 17) >>> 0)) >>> 0)) >>> 0)) >>> 0);
  state_39_bias = (((state_39_bits + 102) & 255) >>> 0);
  table_28_bits = _maj(src[97], initial[116], src[30]);
  shifted_bias = pshr(state_39_bias, 1);
  out[28] = _maj(out[2], shifted_bias, table_28_bits);
  table_35_lookup = out[(((initial[41] & 63) >>> 0) + 64)];
  bias_12_lookup = out[(((st[188] & 63) >>> 0) + 64)];
  table_35_bits = _maj(initial[247], src[96], table_35_lookup);
  shifted_table = ((((pshl(src[111], ((initial[4] & 7) >>> 0)) & 255) >>> 0) ^ pshr(src[111], (((-initial[4]) & 7) >>> 0))) >>> 0);
  out[35] = (((src[35] + _maj(out[62], shifted_table, table_35_bits)) & 255) >>> 0);
  square_input = ((((((src[53] ^ 35) >>> 0) & ((src[123] ^ 255) >>> 0)) >>> 0) ^ 35) >>> 0);
  out[20] = (((square_input * square_input) & 255) >>> 0);
  out[42] = (((src[42] + (src[3] + (246 - ((src[125] & 37) >>> 0)))) & 255) >>> 0);
  bias_bits = _maj(src[81], src[73], bias_0_lookup);
  shifted_constant = ((((pshl(55, ((src[3] & 7) >>> 0)) & 255) >>> 0) ^ pshr(55, (((-src[3]) & 7) >>> 0))) >>> 0);
  reduced = _reduction_input([((((((src[117] ^ 79) >>> 0) & ((bias_bits ^ 79) >>> 0)) >>> 0) ^ 79) >>> 0), pdiv(bias_1_lookup, 5), ((((initial[125] & 201) >>> 0) ^ (((((bias_2_lookup + 2) & 255) >>> 0) ^ 253) >>> 0)) >>> 0), ((cubed_bits ^ 128) >>> 0), (((bias_4_lookup + 26) & 255) >>> 0), (((scaled_lookup + 111) & 255) >>> 0), ((((((((src[68] & 159) >>> 0) ^ 62) >>> 0) & (bias_6_lookup * bias_6_lookup)) >>> 0) ^ 75) >>> 0), ((((((src[82] ^ 45) >>> 0) & ((shifted_constant ^ 45) >>> 0)) >>> 0) ^ 45) >>> 0), state_39_bias, ((((((((initial[148] | table_52_left) >>> 0) & 198) >>> 0) ^ 36) >>> 0) ^ ((bias_9_lookup & 32) >>> 0)) >>> 0), ((FILE_KEY_FIXED_TABLE[((initial[239] & 63) >>> 0)] ^ 115) >>> 0), (((((((initial[69] & 85) >>> 0) | 34) >>> 0) * ((bias_11_lookup ^ 255) >>> 0)) & 255) >>> 0), ((bias_12_lookup ^ 115) >>> 0)]);
  return [st, out, reduced];
}
