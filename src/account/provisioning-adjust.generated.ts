// @ts-nocheck
// Pure-TS provisioning seed/mixer adjustment kernels, simplified from Hiro@e3e24da
// hiro/auth/provisioning_adjust.py (commits 3ed6a5c, c16abff); preserves exact byte behavior.
import { adiProvMixerWorkingBase, adiProvSeedWorkingBase } from "./auth-tables.generated.js";

const _WORKING_BASE_SEED = adiProvSeedWorkingBase;
const _WORKING_BASE_MIXER = adiProvMixerWorkingBase;

function _byte(value: number): number { return value & 0xff; }
function _cube(value: number): number { const v = value & 0xff; return (v * v * v) & 0xff; }
function _maj(a: number, b: number, c: number): number { return ((a & b) | (c & (a | b))) & 0xff; }
function _mux(s: number, t: number, f: number): number { return ((s & t) | ((s ^ 0xff) & f)) & 0xff; }
function _rotl(value: number, count: number): number { return provRotl8(value, count); }
export function provRotl8(v: number, count: number): number {
  const b = v & 0xff;
  const c = count & 7;
  return (((b << c) | (b >>> ((8 - c) & 7))) & 0xff);
}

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

function py_adjust_hardware_seed(state: Uint8Array, output: Uint8Array, parameters: Uint8Array): any[] {
  let adjustments: any;
  let combined_left: any;
  let combined_lookups: any;
  let combined_right: any;
  let difference_right: any;
  let fixed: any;
  let folded_bits: any;
  let index: any;
  let initial: any;
  let local: any;
  let lookup_bias: any;
  let lookup_difference: any;
  let output_0_lookup: any;
  let output_21_lookup: any;
  let output_8_lookup: any;
  let output_9_shift: any;
  let output_delta: any;
  let result_input: any;
  let result_state: any;
  let result_tables: any;
  let shifted_constant: any;
  let shifted_lookup: any;
  let slot: any;
  let square_adjustment: any;
  let square_input: any;
  let square_lookup: any;
  let squared_lookup: any;
  let state_10_lookup: any;
  let state_163_right: any;
  let state_192_shift: any;
  let state_77_bits: any;
  let state_77_left: any;
  let state_77_right: any;
  let state_bits: any;
  let table_10_lookup: any;
  let table_11_left: any;
  let table_11_right: any;
  let table_22_shift: any;
  let table_26_lookup: any;
  let table_2_left: any;
  let table_2_right: any;
  let table_34_mask: any;
  let table_36_mask: any;
  let table_45_lookup: any;
  let table_5_lookup: any;
  let table_7_lookup: any;
  let working: any;
  state = new Uint8Array(state);
  initial = new Uint8Array(state);
  working = new Uint8Array(_WORKING_BASE_SEED);
  local = new Uint8Array(64);
  fixed = new Uint8Array(64);
  for (index = 0; index < 64; index++) {
    local[index] = ((parameters[(64 + index)] ^ 120) >>> 0);
    fixed[index] = _byte((parameters[index] + 233));
  }
  result_state = {};
  result_tables = {};
  result_input = new Uint8Array([]);
  table_26_lookup = fixed[((initial[90] & 63) >>> 0)];
  working[26] = ((pshr((initial[75] * table_26_lookup), 1) & 255) >>> 0);
  state[197] = (((initial[69] + initial[197]) & 255) >>> 0);
  working[40] = ((initial[231] ^ 243) >>> 0);
  state[239] = (((initial[239] + 225) & 255) >>> 0);
  state_bits = ((((initial[153] & 26) >>> 0) | ((initial[194] & 228) >>> 0)) >>> 0);
  local[23] = pshr(state_bits, 1);
  local[6] = 40;
  table_5_lookup = working[((initial[153] & 63) >>> 0)];
  working[5] = (((85 - ((table_5_lookup & 24) >>> 0)) & 255) >>> 0);
  local[5] = (((pdiv(fixed[((initial[17] & 63) >>> 0)], 5) * 2) & 255) >>> 0);
  shifted_constant = ((((pshl(119, ((initial[230] & 7) >>> 0)) & 255) >>> 0) ^ pshr(119, (((-initial[230]) & 7) >>> 0))) >>> 0);
  working[11] = ((shifted_constant & 16) >>> 0);
  table_22_shift = working[((initial[112] & 63) >>> 0)];
  state[64] = (((working[((initial[103] & 63) >>> 0)] + initial[64]) & 255) >>> 0);
  state[11] = pshr(initial[121], 1);
  working[32] = 229;
  working[52] = 254;
  table_45_lookup = working[((initial[59] & 63) >>> 0)];
  shifted_lookup = ((pshr(((((local[((initial[51] & 63) >>> 0)] & 144) >>> 0) | 42) >>> 0), ((((table_22_shift & 2) >>> 0) | 1) >>> 0)) ^ ((pshl(table_22_shift, 5) & 64) >>> 0)) >>> 0);
  local[22] = (((shifted_lookup + 98) & 255) >>> 0);
  working[45] = (((155 - ((pshr(table_45_lookup, 1) & 28) >>> 0)) & 255) >>> 0);
  working[53] = 94;
  local[12] = 132;
  output_8_lookup = local[((initial[75] & 63) >>> 0)];
  table_2_left = fixed[((initial[198] & 63) >>> 0)];
  table_2_right = fixed[((initial[163] & 63) >>> 0)];
  working[2] = (((((((((((table_2_left | table_2_right) >>> 0) & 200) >>> 0) | ((((table_2_left & table_2_right) >>> 0) & 4) >>> 0)) >>> 0) | ((initial[65] & 51) >>> 0)) >>> 0) + 124) & 255) >>> 0);
  state[81] = ((((state[239] * 2) + 164) & 255) >>> 0);
  difference_right = working[((initial[83] & 63) >>> 0)];
  working[41] = (((((((state[64] ^ 255) >>> 0) * ((initial[151] ^ 45) >>> 0)) & 255) >>> 0) ^ 161) >>> 0);
  state_192_shift = working[((initial[158] & 63) >>> 0)];
  state[192] = ((initial[192] ^ ((((pshl(80, ((state_192_shift & 7) >>> 0)) & 255) >>> 0) ^ pshr(80, (((-state_192_shift) & 7) >>> 0))) >>> 0)) >>> 0);
  combined_left = working[((initial[191] & 63) >>> 0)];
  combined_right = fixed[((initial[175] & 63) >>> 0)];
  state[76] = 66;
  working[49] = 195;
  state[131] = (((initial[131] + (-((pdiv(fixed[((initial[160] & 63) >>> 0)], 3) & 118) >>> 0))) & 255) >>> 0);
  state_10_lookup = local[((initial[210] & 63) >>> 0)];
  state[10] = (((initial[10] + (((state_10_lookup & 202) >>> 0) + 6)) & 255) >>> 0);
  working[22] = (((230 - ((((((working[((initial[72] & 63) >>> 0)] & initial[139]) >>> 0) & 167) >>> 0) ^ ((initial[139] & 133) >>> 0)) >>> 0)) & 255) >>> 0);
  lookup_difference = ((((((-local[((initial[130] & 63) >>> 0)]) + difference_right) & 255) >>> 0) | 8) >>> 0);
  lookup_bias = (((243 - lookup_difference) & 255) >>> 0);
  local[14] = (((local[((initial[48] & 63) >>> 0)] + (218 - ((((((fixed[((lookup_bias & 63) >>> 0)] ^ 148) >>> 0) & ((working[11] ^ 255) >>> 0)) >>> 0) ^ 148) >>> 0))) & 255) >>> 0);
  combined_lookups = ((((((combined_left ^ 125) >>> 0) & ((combined_right ^ 125) >>> 0)) >>> 0) ^ 125) >>> 0);
  folded_bits = _rotl(combined_lookups, 1);
  working[51] = ((folded_bits ^ 193) >>> 0);
  output_9_shift = local[((initial[146] & 63) >>> 0)];
  square_lookup = working[((initial[247] & 63) >>> 0)];
  working[32] = ((working[32] ^ (((((initial[203] & 225) >>> 0) + 218) & 255) >>> 0)) >>> 0);
  output_21_lookup = local[((initial[211] & 63) >>> 0)];
  state_77_left = fixed[((initial[180] & 63) >>> 0)];
  state_77_right = fixed[((initial[194] & 63) >>> 0)];
  state_77_bits = ((((initial[23] | state_77_left) >>> 0) & 185) >>> 0);
  state[77] = _maj(((((initial[23] & state_77_left) >>> 0) | state_77_bits) >>> 0), (((state_77_right * 3) & 255) >>> 0), 117);
  working[57] = (((lookup_difference + 186) & 255) >>> 0);
  local[53] = initial[238];
  local[41] = _cube(((fixed[((lookup_bias & 63) >>> 0)] & 99) >>> 0));
  working[29] = (((156 - initial[207]) & 255) >>> 0);
  local[49] = ((((((initial[115] & 117) >>> 0) ^ 156) >>> 0) ^ ((fixed[((initial[113] & 63) >>> 0)] & 138) >>> 0)) >>> 0);
  table_36_mask = local[((initial[242] & 63) >>> 0)];
  working[36] = ((((fixed[((working[((initial[185] & 63) >>> 0)] & 63) >>> 0)] ^ 197) >>> 0) ^ ((table_36_mask & 122) >>> 0)) >>> 0);
  local[46] = ((((((((pshl(246, (((-initial[128]) & 7) >>> 0)) & 255) >>> 0) ^ pshr(246, ((initial[128] & 7) >>> 0))) >>> 0) & 28) >>> 0) ^ 75) >>> 0);
  local[48] = 212;
  table_10_lookup = working[((initial[166] & 63) >>> 0)];
  working[10] = ((((table_10_lookup & 246) >>> 0) ^ 216) >>> 0);
  square_input = ((((((local[6] ^ 255) >>> 0) & ((square_lookup ^ 105) >>> 0)) >>> 0) ^ 105) >>> 0);
  squared_lookup = (((square_input * square_input) & 255) >>> 0);
  table_34_mask = working[((initial[147] & 63) >>> 0)];
  working[34] = (((working[((((squared_lookup & 63) >>> 0) ^ 11) >>> 0)] + (((((((initial[53] ^ 51) >>> 0) & ((table_34_mask ^ 51) >>> 0)) >>> 0) ^ 51) >>> 0) + 213)) & 255) >>> 0);
  state_163_right = local[((initial[56] & 63) >>> 0)];
  square_adjustment = ((squared_lookup ^ 203) >>> 0);
  state[163] = (((initial[163] - (((((working[((initial[143] & 63) >>> 0)] * 3) & 38) >>> 0) | ((_mux(square_adjustment, local[((initial[116] & 63) >>> 0)], state_163_right) & 217) >>> 0)) >>> 0)) & 255) >>> 0);
  local[8] = 47;
  table_7_lookup = fixed[((state[76] & 63) >>> 0)];
  working[7] = (((168 - _maj(working[51], table_7_lookup, 24)) & 255) >>> 0);
  working[2] = pdiv(((lookup_bias | 195) >>> 0), 5);
  working[23] = 26;
  output_0_lookup = fixed[((initial[130] & 63) >>> 0)];
  table_11_left = local[((initial[32] & 63) >>> 0)];
  table_11_right = fixed[((state[10] & 63) >>> 0)];
  working[11] = ((initial[237] & _maj(table_11_left, table_11_right, 222)) >>> 0);
  state[32] = (((initial[32] + (-((((pdiv(initial[111], 5) & ((folded_bits ^ 62) >>> 0)) >>> 0) | ((working[51] & 25) >>> 0)) >>> 0))) & 255) >>> 0);
  output_delta = ((((initial[180] & 195) >>> 0) | 16) >>> 0);
  adjustments = [(((231 - (((((output_0_lookup & 136) >>> 0) | 23) >>> 0) * ((((output_0_lookup & 136) >>> 0) | 23) >>> 0))) & 255) >>> 0), 120, 221, 111, 121, 178, (((179 - lookup_difference) & 255) >>> 0), 136, (((((shifted_constant & 146) >>> 0) + (29 - _maj((((output_8_lookup + 207) & 255) >>> 0), output_delta, 45))) & 255) >>> 0), ((((pshl(fixed[((initial[127] & 63) >>> 0)], (((output_9_shift + 6) & 7) >>> 0)) & 255) >>> 0) ^ pshr(fixed[((initial[127] & 63) >>> 0)], (((2 - output_9_shift) & 7) >>> 0))) >>> 0), 167, square_adjustment, 63, 65, 185, 6, 224, 187, working[51], 177, 99, (((fixed[((initial[187] & 63) >>> 0)] + (((output_21_lookup & 97) >>> 0) + 200)) & 255) >>> 0), 195, 59, 125, (((shifted_lookup + 98) & 255) >>> 0), 195, 211, 165, 147, 148, 222];
  for (index = 0; index < adjustments.length; index++) {
    slot = pmod(index, output.length);
    output[slot] = (((output[slot] + adjustments[index]) & 255) >>> 0);
  }
  for (index = 0; index < 64; index++) {
    slot = pmod(index, output.length);
    output[slot] = ((output[slot] ^ ((working[index] ^ local[index]) >>> 0)) >>> 0);
  }
  return [initial, state, working, local, fixed, result_state, result_tables, result_input];
}

function py_adjust_hardware_mixer(state: Uint8Array, output: Uint8Array, parameters: Uint8Array): any[] {
  let adjustments: any;
  let combined_left: any;
  let combined_lookups: any;
  let combined_right: any;
  let cubed_bits: any;
  let fixed: any;
  let index: any;
  let initial: any;
  let local: any;
  let lookup_index: any;
  let majority_bits: any;
  let majority_left: any;
  let majority_right: any;
  let output_2_shift: any;
  let output_30_left: any;
  let output_30_right: any;
  let output_7_lookup: any;
  let product: any;
  let result_input: any;
  let result_state: any;
  let result_tables: any;
  let rotated_bits: any;
  let rotation_source: any;
  let scaled_bits: any;
  let selected_bits: any;
  let shift_source: any;
  let shifted_lookup: any;
  let slot: any;
  let state_103_lookup: any;
  let state_23_bits: any;
  let state_95_bits: any;
  let table_11_lookup: any;
  let table_11_shift: any;
  let table_2_bits: any;
  let table_2_left: any;
  let table_2_mask: any;
  let table_2_right: any;
  let table_32_lookup: any;
  let table_36_left: any;
  let table_bits: any;
  let working: any;
  state = new Uint8Array(state);
  initial = new Uint8Array(state);
  working = new Uint8Array(_WORKING_BASE_MIXER);
  local = new Uint8Array(64);
  fixed = new Uint8Array(64);
  for (index = 0; index < 64; index++) {
    local[index] = ((parameters[(64 + index)] ^ 125) >>> 0);
    fixed[index] = _byte((parameters[index] + 186));
  }
  result_state = {};
  result_tables = {};
  result_input = new Uint8Array([]);
  working[26] = ((initial[54] ^ 115) >>> 0);
  working[40] = 250;
  local[25] = 75;
  local[47] = (((((19 - ((local[((initial[144] & 63) >>> 0)] & 238) >>> 0)) & 255) >>> 0) ^ 202) >>> 0);
  local[58] = (((232 - initial[97]) & 255) >>> 0);
  state[227] = initial[63];
  local[26] = (((177 - (((initial[148] + 107) & 237) >>> 0)) & 255) >>> 0);
  state[34] = (((working[((initial[28] & 63) >>> 0)] + (initial[34] + 75)) & 255) >>> 0);
  local[8] = ((((fixed[((initial[41] & 63) >>> 0)] & 18) >>> 0) ^ 18) >>> 0);
  rotation_source = fixed[((initial[191] & 63) >>> 0)];
  table_2_left = working[((initial[103] & 63) >>> 0)];
  table_2_right = working[((initial[24] & 63) >>> 0)];
  working[2] = _maj((((initial[80] * table_2_left) & 255) >>> 0), (((table_2_right * 154) & 255) >>> 0), 118);
  state[199] = (((initial[199] + ((-((initial[178] & 165) >>> 0)) + (-(((initial[114] * 3) & 90) >>> 0)))) & 255) >>> 0);
  working[38] = (((fixed[((initial[29] & 63) >>> 0)] + 65) & 255) >>> 0);
  state[95] = (((initial[95] + (-local[((initial[5] & 63) >>> 0)])) & 255) >>> 0);
  working[15] = ((((working[((initial[52] & 63) >>> 0)] * 2) + (235 - _cube(initial[54]))) & 255) >>> 0);
  working[10] = (((initial[148] + 205) & 255) >>> 0);
  working[50] = 66;
  table_11_lookup = working[((initial[184] & 63) >>> 0)];
  table_11_shift = working[((initial[65] & 63) >>> 0)];
  local[14] = ((((((local[58] | 146) >>> 0) * ((local[58] | 146) >>> 0)) + 38) & 255) >>> 0);
  local[28] = ((((((-initial[51]) + ((initial[158] & local[((initial[37] & 63) >>> 0)]) >>> 0)) & 255) >>> 0) ^ 173) >>> 0);
  local[11] = ((((pshl(((table_11_lookup & 129) >>> 0), ((((table_11_shift & 4) >>> 0) ^ 5) >>> 0)) & 255) >>> 0) ^ pshr(((table_11_lookup & 129) >>> 0), ((((table_11_shift & 4) >>> 0) | 3) >>> 0))) >>> 0);
  output_2_shift = working[((initial[109] & 63) >>> 0)];
  majority_left = fixed[((initial[245] & 63) >>> 0)];
  majority_right = fixed[((initial[45] & 63) >>> 0)];
  local[62] = ((((initial[69] & 16) >>> 0) ^ ((((pshl(initial[112], 1) & 108) >>> 0) ^ 107) >>> 0)) >>> 0);
  rotated_bits = ((((((initial[162] & _rotl(rotation_source, 7)) >>> 0) | ((((initial[162] | ((pshr(rotation_source, 1) ^ 100) >>> 0)) >>> 0) & 24) >>> 0)) >>> 0) ^ 99) >>> 0);
  working[42] = 150;
  state[24] = ((((((fixed[((rotated_bits & 63) >>> 0)] & 50) >>> 0) ^ 109) >>> 0) ^ ((local[((initial[24] & 63) >>> 0)] & 71) >>> 0)) >>> 0);
  state_95_bits = (((((((initial[95] & 22) >>> 0) ^ 49) >>> 0) + 99) & 255) >>> 0);
  working[3] = ((((state_95_bits & 138) >>> 0) | 100) >>> 0);
  combined_left = local[((initial[74] & 63) >>> 0)];
  cubed_bits = _cube(((((((initial[200] ^ 127) >>> 0) & ((state_95_bits ^ 255) >>> 0)) >>> 0) ^ 255) >>> 0));
  combined_right = local[(((22 - cubed_bits) & 63) >>> 0)];
  local[40] = (((_cube(((((initial[245] & 24) >>> 0) | 99) >>> 0)) + 174) & 255) >>> 0);
  state[174] = ((((-fixed[((working[((initial[92] & 63) >>> 0)] & 63) >>> 0)]) + ((-fixed[((initial[6] & 63) >>> 0)]) + initial[174])) & 255) >>> 0);
  state_103_lookup = working[((initial[59] & 63) >>> 0)];
  majority_bits = _maj(majority_left, majority_right, state_95_bits);
  table_bits = ((((((local[26] ^ 153) >>> 0) & ((majority_bits ^ 153) >>> 0)) >>> 0) ^ 39) >>> 0);
  selected_bits = ((((((state_103_lookup ^ 44) >>> 0) & ((table_bits ^ 44) >>> 0)) >>> 0) ^ 44) >>> 0);
  shift_source = ((initial[21] | fixed[((state[34] & 63) >>> 0)]) >>> 0);
  state[103] = ((initial[103] ^ ((((pshl(selected_bits, ((shift_source & 7) >>> 0)) & 255) >>> 0) ^ pshr(selected_bits, (((-shift_source) & 7) >>> 0))) >>> 0)) >>> 0);
  working[60] = 155;
  state_23_bits = ((((initial[45] & 244) >>> 0) ^ ((pdiv(fixed[((initial[173] & 63) >>> 0)], 3) & 9) >>> 0)) >>> 0);
  state[23] = ((state_23_bits ^ 2) >>> 0);
  shifted_lookup = ((((pshl(fixed[8], (((-initial[120]) & 7) >>> 0)) & 255) >>> 0) ^ pshr(fixed[8], ((initial[120] & 7) >>> 0))) >>> 0);
  scaled_bits = ((((((rotated_bits * 3) & 61) >>> 0) + rotated_bits) & 255) >>> 0);
  state[235] = ((initial[235] ^ _maj(scaled_bits, shifted_lookup, 222)) >>> 0);
  working[15] = (((working[15] + 50) & 255) >>> 0);
  working[53] = ((((((((working[38] & 28) >>> 0) ^ 28) >>> 0) | ((((0 - cubed_bits) + 150) & working[38]) >>> 0)) >>> 0) ^ 19) >>> 0);
  state[126] = ((initial[126] ^ ((((local[((initial[74] & 63) >>> 0)] * 3) + 177) & 255) >>> 0)) >>> 0);
  state[224] = 238;
  state[253] = initial[146];
  table_36_left = local[((state[235] & 63) >>> 0)];
  state[10] = (((initial[10] + 125) & 255) >>> 0);
  working[36] = (((((initial[99] * 2) & 255) >>> 0) ^ ((((((table_36_left & 15) >>> 0) ^ 225) >>> 0) ^ ((working[((initial[111] & 63) >>> 0)] & 240) >>> 0)) >>> 0)) >>> 0);
  output_30_left = working[((initial[9] & 63) >>> 0)];
  output_30_right = local[((initial[168] & 63) >>> 0)];
  combined_lookups = ((((((combined_left ^ 45) >>> 0) & ((combined_right ^ 45) >>> 0)) >>> 0) ^ 44) >>> 0);
  lookup_index = ((pshr(combined_lookups, 1) ^ 6) >>> 0);
  working[13] = 10;
  table_2_mask = local[((initial[53] & 63) >>> 0)];
  table_2_bits = ((fixed[((initial[105] & 63) >>> 0)] | 72) >>> 0);
  working[2] = ((((((table_2_bits ^ 232) >>> 0) & ((table_2_mask ^ 23) >>> 0)) >>> 0) ^ 232) >>> 0);
  product = (((local[((initial[22] & 63) >>> 0)] * fixed[((initial[165] & 63) >>> 0)]) & 255) >>> 0);
  working[55] = (((product * product) & 255) >>> 0);
  output_7_lookup = fixed[((working[((initial[62] & 63) >>> 0)] & 63) >>> 0)];
  state[252] = ((initial[252] ^ 92) >>> 0);
  working[51] = (((((initial[210] | (local[58] + local[((pdiv(output_7_lookup, 5) ^ 52) >>> 0)])) >>> 0) + 250) & 255) >>> 0);
  state[33] = (((initial[33] + (-pshr((working[((initial[249] & 63) >>> 0)] * 161), 1))) & 255) >>> 0);
  local[27] = ((((initial[217] * initial[217]) + 220) & 255) >>> 0);
  state[172] = ((((initial[172] ^ 213) >>> 0) ^ ((initial[40] & 81) >>> 0)) >>> 0);
  working[56] = ((((((((((((initial[106] & lookup_index) >>> 0) ^ 131) >>> 0) ^ ((((initial[22] & lookup_index) >>> 0) & 36) >>> 0)) >>> 0) ^ ((initial[106] & 24) >>> 0)) >>> 0) ^ ((initial[22] & 36) >>> 0)) >>> 0) ^ ((lookup_index & 139) >>> 0)) >>> 0);
  table_32_lookup = fixed[((initial[181] & 63) >>> 0)];
  working[32] = (((((((((local[((initial[130] & 63) >>> 0)] & 50) >>> 0) | ((fixed[((initial[213] & 63) >>> 0)] & 205) >>> 0)) >>> 0) & ((((((local[8] ^ 186) >>> 0) & ((table_32_lookup ^ 186) >>> 0)) >>> 0) ^ 186) >>> 0)) >>> 0) + 232) & 255) >>> 0);
  local[1] = ((local[((initial[35] & 63) >>> 0)] ^ 60) >>> 0);
  adjustments = [((lookup_index ^ 231) >>> 0), 70, ((((pshl((((fixed[((initial[254] & 63) >>> 0)] * 3) & 255) >>> 0), ((output_2_shift & 7) >>> 0)) & 255) >>> 0) ^ pshr((((fixed[((initial[254] & 63) >>> 0)] * 3) & 255) >>> 0), (((-output_2_shift) & 7) >>> 0))) >>> 0), 250, 15, 44, 12, ((pdiv(output_7_lookup, 5) ^ 116) >>> 0), 38, (((fixed[((initial[136] & 63) >>> 0)] + 37) & 255) >>> 0), 188, 107, 72, state_95_bits, 72, 161, 208, scaled_bits, ((((pshl(working[((initial[165] & 63) >>> 0)], 1) & 160) >>> 0) ^ ((local[((initial[85] & 63) >>> 0)] & 94) >>> 0)) >>> 0), 58, table_bits, 123, 107, (((150 - cubed_bits) & 255) >>> 0), 238, 66, 119, initial[105], 250, 2, ((((((output_30_left & output_30_right) >>> 0) & 128) >>> 0) | ((((output_30_left | output_30_right) >>> 0) & 86) >>> 0)) >>> 0), 103];
  for (index = 0; index < adjustments.length; index++) {
    slot = pmod(index, output.length);
    output[slot] = (((output[slot] + adjustments[index]) & 255) >>> 0);
  }
  for (index = 0; index < 64; index++) {
    slot = pmod(index, output.length);
    output[slot] = ((output[slot] ^ ((working[index] ^ local[index]) >>> 0)) >>> 0);
  }
  return [initial, state, working, local, fixed, result_state, result_tables, result_input];
}

export function adjustHardwareSeed(state: Uint8Array, output: Uint8Array, parameters: Uint8Array): void {
  const result = py_adjust_hardware_seed(state, output, parameters);
  state.set(result[1] as Uint8Array);
}

export function adjustHardwareMixer(state: Uint8Array, output: Uint8Array, parameters: Uint8Array): void {
  const result = py_adjust_hardware_mixer(state, output, parameters);
  state.set(result[1] as Uint8Array);
}
