// Pure-TS port of Hiro@e3e24da hiro/auth/file_key.py (bound state-file first-stage MD5 key).
import { md5 } from "../crypto/md5.js";
import {
  FILE_KEY_FIXED_TABLE,
  FILE_KEY_INITIAL_TABLES,
  FILE_KEY_INPUT_TO_HASH_MASK,
  FILE_KEY_PREPARATION_BASE,
  FILE_KEY_REDUCTION_TO_HASH_MASK,
} from "./adi-profile-tables.generated.js";
import { mutateFileKeyStateKernel } from "./file-key-kernel.generated.js";

export {
  FILE_KEY_FIXED_TABLE,
  FILE_KEY_INITIAL_TABLES,
  FILE_KEY_INPUT_TO_HASH_MASK,
  FILE_KEY_PREPARATION_BASE,
  FILE_KEY_REDUCTION_TO_HASH_MASK,
};
export const STATE_SIZE = 319;
export const TABLE_SIZE = 128;

function byteValue(v: number): number {
  return v & 0xff;
}
function rotl8(value: number, shift: number): number {
  const v = value & 0xff;
  const s = shift & 7;
  return ((v << s) | (v >>> ((8 - s) & 7))) & 0xff;
}
function wrapped(step: number, offset: number, size: number): number {
  const n = ((step - offset) >>> 0) % size;
  return n;
}

function asBytes(v: Uint8Array | ArrayBufferView, label: string): Uint8Array {
  if (!ArrayBuffer.isView(v)) throw new TypeError(`${label} must be bytes-like`);
  return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

function bindingBytes(bindingWord: number | bigint): Uint8Array {
  const bw = BigInt.asUintN(32, BigInt(bindingWord));
  const binding = Number((bw * 0x01000193n + 0x5fd5f5e1n) & 0xffffffffn);
  const out = new Uint8Array(4);
  out[0] = (binding >>> 24) & 0xff;
  out[1] = (binding >>> 16) & 0xff;
  out[2] = (binding >>> 8) & 0xff;
  out[3] = binding & 0xff;
  return out;
}

export function prepareFileKeyBuffer(
  hardwareDigest: Uint8Array | ArrayBufferView,
  prefix: Uint8Array | ArrayBufferView,
  bindingWord?: number | bigint | null,
): Uint8Array {
  const hw = asBytes(hardwareDigest, "hardware_digest");
  const pfx = asBytes(prefix, "prefix");
  if (hw.length !== 20) throw new Error("hardware digest must be 20 bytes");
  if (pfx.length > 227) throw new Error("file-key prefix exceeds the prepared buffer capacity");
  const prepared = new Uint8Array(FILE_KEY_PREPARATION_BASE);
  for (let i = 0; i < 20; i++) prepared[i] = prepared[i]! ^ hw[i]!;
  for (let i = 0; i < pfx.length; i++) prepared[20 + i] = prepared[20 + i]! ^ pfx[i]!;
  if (bindingWord !== undefined && bindingWord !== null) {
    const b = bindingBytes(bindingWord);
    for (let i = 0; i < 4; i++) prepared[i] = prepared[i]! ^ b[i]!;
  }
  return prepared;
}

export function prepareFileKeyInput(
  hardwareDigest: Uint8Array | ArrayBufferView,
  prefix: Uint8Array | ArrayBufferView,
  bindingWord?: number | bigint | null,
): Uint8Array {
  const prepared = prepareFileKeyBuffer(hardwareDigest, prefix, bindingWord);
  const pfxLen = ArrayBuffer.isView(prefix) ? prefix.byteLength : 0;
  return prepared.slice(0, 28 + pfxLen);
}

export function assembleFileKeyMd5Message(
  hardwareDigest: Uint8Array | ArrayBufferView,
  prefix: Uint8Array | ArrayBufferView,
  reduced: Uint8Array | ArrayBufferView,
  bindingWord?: number | bigint | null,
): Uint8Array {
  const message = prepareFileKeyBuffer(hardwareDigest, prefix, bindingWord);
  for (let i = 0; i < message.length; i++) {
    message[i] = message[i]! ^ FILE_KEY_INPUT_TO_HASH_MASK[i % 16]!;
  }
  const red = asBytes(reduced, "reduced");
  for (let i = 0; i < 16; i++) {
    message[i] = red[i]! ^ FILE_KEY_REDUCTION_TO_HASH_MASK[i]!;
  }
  return message;
}

export function mixFileKeyState(state: Uint8Array, steps = 1276): Uint8Array {
  if (steps > 4 * STATE_SIZE) throw new Error("file-key diffusion step count exceeds four passes");
  for (let step = 0; step < steps; step++) {
    const slot = step % STATE_SIZE;
    const first = state[slot]! ^ rotl8(state[wrapped(step, 13, STATE_SIZE)]!, 3);
    const second = rotl8(state[wrapped(step, 57, STATE_SIZE)]!, 5);
    const third = rotl8(state[wrapped(step, 155, STATE_SIZE)]!, 7);
    state[slot] = byteValue(first + second - third);
  }
  return state;
}

export function diffuseFileKeyInput(data: Uint8Array | ArrayBufferView): Uint8Array {
  const raw = asBytes(data, "data");
  if (raw.length === 0) throw new Error("file-key diffusion needs a nonempty input");
  const size = raw.length;
  const state = new Uint8Array(STATE_SIZE);
  for (let i = 0; i < STATE_SIZE; i++) state[i] = raw[i % size]!;
  return mixFileKeyState(state);
}

export function foldFileKeyBytes(data: Uint8Array, values: Uint8Array | readonly number[]): void {
  if (data.length === 0) throw new Error("file-key folding needs a nonempty input");
  const size = data.length;
  for (let i = 0; i < values.length; i++) {
    data[i % size] = data[i % size]! ^ (values[i]! & 0xff);
  }
}

export function mixFileKeyInput(data: Uint8Array, steps = 256): void {
  const size = data.length;
  if (size === 0 || size > 0xffffffff || steps > 256) {
    throw new Error("invalid file-key input size or mixing step count");
  }
  for (let step = 0; step < steps; step++) {
    const slot = step % size;
    const first = rotl8(data[wrapped(step, 7, size)]!, 1);
    const second = rotl8(data[wrapped(step, 37, size)]!, 6);
    const third = rotl8(data[wrapped(step, 177, size)]!, 5);
    data[slot] = data[slot]! ^ first ^ second ^ third;
  }
}

export interface FileKeyMutationResult {
  state: Uint8Array;
  tables: Uint8Array;
  reduced: Uint8Array;
}

export function mutateFileKeyState(
  initial: Uint8Array | ArrayBufferView,
  tables: Uint8Array | ArrayBufferView,
): FileKeyMutationResult {
  const init = asBytes(initial, "initial");
  const tab = asBytes(tables, "tables");
  if (init.length !== STATE_SIZE || tab.length !== TABLE_SIZE) {
    throw new Error("file-key mutation needs a 319-byte state and 128-byte tables");
  }
  const [state, outTables, reduced] = mutateFileKeyStateKernel(init, tab) as [Uint8Array, Uint8Array, Uint8Array];
  return { state, tables: outTables, reduced };
}

export function deriveFileKeyDigest(
  hardwareDigest: Uint8Array | ArrayBufferView,
  prefix: Uint8Array | ArrayBufferView,
  bindingWord?: number | bigint | null,
): Uint8Array {
  const prepared = prepareFileKeyInput(hardwareDigest, prefix, bindingWord);
  const diffused = diffuseFileKeyInput(prepared);
  const { state, tables, reduced } = mutateFileKeyState(diffused, FILE_KEY_INITIAL_TABLES);
  foldFileKeyBytes(reduced, tables.subarray(0, 64));
  foldFileKeyBytes(reduced, tables.subarray(64));
  foldFileKeyBytes(reduced, state);
  mixFileKeyInput(reduced);
  const message = assembleFileKeyMd5Message(hardwareDigest, prefix, reduced, bindingWord);
  return md5(message);
}

export const fileKey = {
  STATE_SIZE,
  TABLE_SIZE,
  prepareFileKeyBuffer,
  prepareFileKeyInput,
  assembleFileKeyMd5Message,
  mixFileKeyState,
  diffuseFileKeyInput,
  foldFileKeyBytes,
  mixFileKeyInput,
  mutateFileKeyState,
  deriveFileKeyDigest,
};
