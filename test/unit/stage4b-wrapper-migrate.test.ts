import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  WRAPPER_A2,
  WRAPPER_B2,
  WRAPPER_C2,
  WRAPPER_M5FCF0,
  WRAPPER_M5FFD8,
  WRAPPER_MASK_26,
  WRAPPER_MCA80,
  WRAPPER_P1,
  WRAPPER_P2,
  WRAPPER_TABLES_INIT,
  WRAPPER_T_PRE,
  wrapperDeriveAesKey,
  wrapperDeriveCa60,
  wrapperDiffuseByte,
  wrapperDiffuseState,
  wrapperFoldStatePlus83,
  wrapperFoldTables,
  wrapperInitState,
  wrapperMixStageC,
  wrapperMutateB,
  wrapperRunFlow,
  wrapperXcyc,
  wrapperXformCt,
  type WrapperFields,
} from "../../src/account/wrapper-container.js";
import {
  convertWrapperFiles,
  readWrapperFiles,
  type WrapperFileMap,
} from "../../src/account/wrapper-migrate.js";
import { openSqliteReadOnly, walChecksumBytes } from "../../src/account/wrapper-sqlite.js";
import {
  wrapperMixFirst,
  wrapperMixSecond,
  wrapperVFromAid,
} from "../../src/account/wrapper-v.js";
import { STATE_PROFILE_STORE } from "../../src/account/index.js";
import { aesEcbEncrypt, md5, sha1, sha256 } from "../../src/crypto/index.js";
import { Manager } from "../../src/manager.js";
import type { HttpClient } from "../../src/net/http.js";
import {
  EncryptedStateStore,
  MemoryStateStore,
  createAesGcmStorageCodec,
} from "../../src/store/index.js";
import { readWrapperDirFiles } from "../../src/store/node-fs.js";
import {
  concat as concatBytes,
  fromHex,
  putU16be,
  putU32be,
  putU64be,
  toB64,
  toHex,
  utf8,
} from "../../src/util/bytes.js";

// ---- Minimal pure-TS SQLite 3 fixture builder (matching amcore-hiro-go wrapper_migrate_test.go) ----

type TestSqlVal = null | number | bigint | string | Uint8Array;
interface TestSqlRow {
  rowid: number;
  vals: TestSqlVal[];
}
interface TestSqlTable {
  name: string;
  ddl: string;
  rows: TestSqlRow[];
}

function appendVarint(dst: number[], vIn: bigint): void {
  let v = vIn;
  if (v > 0x00ffffffffffffffn) {
    const buf = new Array<number>(9);
    buf[8] = Number(v & 0xffn);
    v >>= 8n;
    for (let i = 7; i >= 0; i--) {
      buf[i] = Number(v & 0x7fn) | 0x80;
      v >>= 7n;
    }
    dst.push(...buf);
    return;
  }
  const tmp: number[] = [];
  tmp.push(Number(v & 0x7fn));
  v >>= 7n;
  while (v > 0n) {
    tmp.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  for (let i = tmp.length - 1; i >= 0; i--) dst.push(tmp[i]!);
}

function encodeSqlInt(hdr: number[], body: number[], v: bigint): void {
  if (v === 0n) {
    appendVarint(hdr, 8n);
  } else if (v === 1n) {
    appendVarint(hdr, 9n);
  } else if (v >= -128n && v <= 127n) {
    appendVarint(hdr, 1n);
    body.push(Number(v & 0xffn));
  } else if (v >= -32768n && v <= 32767n) {
    appendVarint(hdr, 2n);
    body.push(Number((v >> 8n) & 0xffn), Number(v & 0xffn));
  } else if (v >= -8388608n && v <= 8388607n) {
    appendVarint(hdr, 3n);
    body.push(Number((v >> 16n) & 0xffn), Number((v >> 8n) & 0xffn), Number(v & 0xffn));
  } else if (v >= -2147483648n && v <= 2147483647n) {
    appendVarint(hdr, 4n);
    const b = new Uint8Array(4);
    putU32be(b, 0, Number(v & 0xffffffffn));
    body.push(...b);
  } else {
    appendVarint(hdr, 6n);
    const b = new Uint8Array(8);
    putU64be(b, 0, BigInt.asUintN(64, v));
    body.push(...b);
  }
}

function encodeSqlRecord(vals: TestSqlVal[]): Uint8Array {
  const hdr: number[] = [];
  const body: number[] = [];
  for (const v of vals) {
    if (v === null) {
      appendVarint(hdr, 0n);
    } else if (typeof v === "bigint") {
      encodeSqlInt(hdr, body, v);
    } else if (typeof v === "number") {
      if (Number.isInteger(v) && !Object.is(v, -0)) {
        encodeSqlInt(hdr, body, BigInt(v));
      } else {
        appendVarint(hdr, 7n);
        const b = new Uint8Array(8);
        new DataView(b.buffer).setFloat64(0, v, false);
        body.push(...b);
      }
    } else if (typeof v === "string") {
      const raw = utf8(v);
      appendVarint(hdr, BigInt(raw.byteLength * 2 + 13));
      body.push(...raw);
    } else {
      appendVarint(hdr, BigInt(v.byteLength * 2 + 12));
      body.push(...v);
    }
  }
  let hdrLen = BigInt(hdr.length + 1);
  for (;;) {
    const lenBuf: number[] = [];
    appendVarint(lenBuf, hdrLen);
    if (BigInt(lenBuf.length + hdr.length) === hdrLen) {
      return new Uint8Array([...lenBuf, ...hdr, ...body]);
    }
    hdrLen = BigInt(lenBuf.length + hdr.length);
  }
}

function encodeSqlFloat(v: number): { __float: number } {
  return { __float: v };
}

function encodeSqlRecordTyped(vals: Array<TestSqlVal | { __float: number }>): Uint8Array {
  const hdr: number[] = [];
  const body: number[] = [];
  for (const v of vals) {
    if (v && typeof v === "object" && "__float" in v) {
      appendVarint(hdr, 7n);
      const b = new Uint8Array(8);
      new DataView(b.buffer).setFloat64(0, v.__float, false);
      body.push(...b);
    } else if (v === null) {
      appendVarint(hdr, 0n);
    } else if (typeof v === "bigint") {
      encodeSqlInt(hdr, body, v);
    } else if (typeof v === "number") {
      encodeSqlInt(hdr, body, BigInt(v));
    } else if (typeof v === "string") {
      const raw = utf8(v);
      appendVarint(hdr, BigInt(raw.byteLength * 2 + 13));
      body.push(...raw);
    } else {
      appendVarint(hdr, BigInt(v.byteLength * 2 + 12));
      body.push(...v);
    }
  }
  let hdrLen = BigInt(hdr.length + 1);
  for (;;) {
    const lenBuf: number[] = [];
    appendVarint(lenBuf, hdrLen);
    if (BigInt(lenBuf.length + hdr.length) === hdrLen) {
      return new Uint8Array([...lenBuf, ...hdr, ...body]);
    }
    hdrLen = BigInt(lenBuf.length + hdr.length);
  }
}

function buildTestSqliteDb(
  pageSize: number,
  tables: Array<{ name: string; ddl: string; rows: Array<{ rowid: number; vals: Array<TestSqlVal | { __float: number }> }> }>,
): Uint8Array {
  const pages: Uint8Array[] = [new Uint8Array(pageSize)];
  const allocPage = (): number => {
    pages.push(new Uint8Array(pageSize));
    return pages.length;
  };
  const makeLeafCell = (rowid: number, payload: Uint8Array): Uint8Array => {
    const u = pageSize;
    const x = u - 35;
    const m = Math.floor(((u - 12) * 32) / 255) - 23;
    let local = payload.byteLength;
    let ovfFirst = 0;
    if (payload.byteLength > x) {
      const k = m + ((payload.byteLength - m) % (u - 4));
      local = k <= x ? k : m;
      let rem = payload.subarray(local);
      let prevPg = 0;
      while (rem.byteLength > 0) {
        const pgNum = allocPage();
        if (ovfFirst === 0) ovfFirst = pgNum;
        if (prevPg !== 0) putU32be(pages[prevPg - 1]!, 0, pgNum);
        const chunk = Math.min(u - 4, rem.byteLength);
        pages[pgNum - 1]!.set(rem.subarray(0, chunk), 4);
        rem = rem.subarray(chunk);
        prevPg = pgNum;
      }
    }
    const cell: number[] = [];
    appendVarint(cell, BigInt(payload.byteLength));
    appendVarint(cell, BigInt(rowid));
    for (let i = 0; i < local; i++) cell.push(payload[i]!);
    if (ovfFirst !== 0) {
      const p = new Uint8Array(4);
      putU32be(p, 0, ovfFirst);
      cell.push(...p);
    }
    return new Uint8Array(cell);
  };
  const writeLeafPage = (pgNum: number, hdrOff: number, cells: Uint8Array[]): void => {
    const pg = pages[pgNum - 1]!;
    pg[hdrOff] = 0x0d;
    putU16be(pg, hdrOff + 3, cells.length);
    let contentOff = pageSize;
    for (let i = 0; i < cells.length; i++) {
      const cell = cells[i]!;
      contentOff -= cell.byteLength;
      pg.set(cell, contentOff);
      putU16be(pg, hdrOff + 8 + i * 2, contentOff);
    }
    putU16be(pg, hdrOff + 5, contentOff === 65536 ? 0 : contentOff);
  };
  const buildTable = (rows: Array<{ rowid: number; vals: Array<TestSqlVal | { __float: number }> }>): number => {
    const leaves: Array<{ pgNum: number; maxKey: number }> = [];
    let curCells: Uint8Array[] = [];
    let curUsed = 8;
    let lastKey = 0;
    const flush = () => {
      const pgNum = allocPage();
      writeLeafPage(pgNum, 0, curCells);
      leaves.push({ pgNum, maxKey: lastKey });
      curCells = [];
      curUsed = 8;
    };
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i]!;
      const rid = r.rowid || i + 1;
      const cell = makeLeafCell(rid, encodeSqlRecordTyped(r.vals));
      if (curCells.length > 0 && curUsed + 2 + cell.byteLength > pageSize) flush();
      curCells.push(cell);
      curUsed += 2 + cell.byteLength;
      lastKey = rid;
    }
    if (leaves.length === 0 || curCells.length > 0) flush();
    if (leaves.length === 1) return leaves[0]!.pgNum;
    const root = allocPage();
    const pg = pages[root - 1]!;
    pg[0] = 0x05;
    const childCount = leaves.length - 1;
    putU16be(pg, 3, childCount);
    putU32be(pg, 8, leaves[leaves.length - 1]!.pgNum);
    let contentOff = pageSize;
    for (let i = 0; i < childCount; i++) {
      const cell: number[] = [];
      const lp = new Uint8Array(4);
      putU32be(lp, 0, leaves[i]!.pgNum);
      cell.push(...lp);
      appendVarint(cell, BigInt(leaves[i]!.maxKey));
      contentOff -= cell.length;
      pg.set(cell, contentOff);
      putU16be(pg, 12 + i * 2, contentOff);
    }
    putU16be(pg, 5, contentOff);
    return root;
  };

  const masterCells: Uint8Array[] = [];
  for (let i = 0; i < tables.length; i++) {
    const tbl = tables[i]!;
    const root = buildTable(tbl.rows);
    const rec = encodeSqlRecord(["table", tbl.name, tbl.name, root, tbl.ddl]);
    masterCells.push(makeLeafCell(i + 1, rec));
  }
  writeLeafPage(1, 100, masterCells);
  const p1 = pages[0]!;
  p1.set(utf8("SQLite format 3\x00"), 0);
  putU16be(p1, 16, pageSize === 65536 ? 1 : pageSize);
  p1[18] = 1;
  p1[19] = 1;
  p1[21] = 64;
  p1[22] = 32;
  p1[23] = 32;
  putU32be(p1, 28, pages.length);
  putU32be(p1, 40, 1);
  putU32be(p1, 44, 4);
  putU32be(p1, 56, 1);
  return concatBytes(...pages);
}

function buildTestWal(
  pageSize: number,
  bigEndian: boolean,
  salt1: number,
  salt2: number,
  frames: Array<{ pageNum: number; dbSize: number; data: Uint8Array; salt1?: number; salt2?: number }>,
): Uint8Array {
  const hdr = new Uint8Array(32);
  putU32be(hdr, 0, bigEndian ? 0x377f0683 : 0x377f0682);
  putU32be(hdr, 4, 3007000);
  putU32be(hdr, 8, pageSize);
  putU32be(hdr, 12, 1);
  putU32be(hdr, 16, salt1);
  putU32be(hdr, 20, salt2);
  let [s0, s1] = walChecksumBytes(hdr.subarray(0, 24), 0, 0, bigEndian);
  putU32be(hdr, 24, s0);
  putU32be(hdr, 28, s1);

  const chunks: Uint8Array[] = [hdr];
  for (const fr of frames) {
    const fh = new Uint8Array(24);
    putU32be(fh, 0, fr.pageNum);
    putU32be(fh, 4, fr.dbSize);
    putU32be(fh, 8, fr.salt1 ?? salt1);
    putU32be(fh, 12, fr.salt2 ?? salt2);
    [s0, s1] = walChecksumBytes(fh.subarray(0, 8), s0, s1, bigEndian);
    [s0, s1] = walChecksumBytes(fr.data, s0, s1, bigEndian);
    putU32be(fh, 16, s0);
    putU32be(fh, 20, s1);
    chunks.push(fh, fr.data);
  }
  return concatBytes(...chunks);
}

function buildSyntheticWrapperContainer(aid: string): { packet: Uint8Array; want: WrapperFields } {
  const prefix = new Uint8Array(33);
  for (let i = 0; i < 33; i++) prefix[i] = i;
  const iv = fromHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
  const v = wrapperVFromAid(aid);
  const buf = WRAPPER_T_PRE.slice();
  for (let i = 0; i < 18; i++) buf[i] = buf[i]! ^ v[i]!;
  for (let i = 0; i < prefix.length; i++) buf[18 + i] = buf[18 + i]! ^ prefix[i]!;
  for (let i = 0; i < 26; i++) buf[i] = buf[i]! ^ WRAPPER_MASK_26[i]!;

  let state = wrapperInitState(buf, 26 + prefix.length, WRAPPER_A2, WRAPPER_B2, WRAPPER_C2, 319);
  state = wrapperDiffuseState(state, 1276);
  const tables = WRAPPER_TABLES_INIT.slice();
  const beforeFt = wrapperMutateB(state, tables);
  const folded = wrapperFoldStatePlus83(wrapperFoldTables(beforeFt, tables), state);
  buf.set(wrapperMixStageC(folded), 0);

  const md5_1 = md5(wrapperXcyc(buf, WRAPPER_MCA80));
  const cb80_2 = wrapperXcyc(wrapperXcyc(md5_1, WRAPPER_MCA80), WRAPPER_M5FCF0);
  const cb80_3 = wrapperXcyc(cb80_2, WRAPPER_M5FFD8);
  const ca50 = md5(concatBytes(WRAPPER_P1, wrapperXcyc(cb80_3, WRAPPER_MCA80), WRAPPER_P2));
  const ca60 = wrapperDeriveCa60(cb80_2);

  const want: WrapperFields = {
    f1: STATE_PROFILE_STORE,
    f2: Uint8Array.from({ length: 60 }, (_, i) => i),
    f3: Uint8Array.from({ length: 272 }, (_, i) => i & 0xff),
    f4: Uint8Array.from({ length: 32 }, (_, i) => i),
    f5: Uint8Array.from({ length: 8 }, (_, i) => i),
  };

  const tlvParts: Uint8Array[] = [];
  const pushTlv = (tag: number, val: Uint8Array) => {
    const h = new Uint8Array(8);
    putU32be(h, 0, tag);
    putU32be(h, 4, val.byteLength);
    tlvParts.push(h, val);
  };
  const f1b = new Uint8Array(8);
  putU64be(f1b, 0, want.f1);
  pushTlv(0x34203837, f1b);
  pushTlv(0x20356520, want.f2);
  pushTlv(0x63332035, want.f3);
  pushTlv(0x320a3030, want.f4);
  pushTlv(0x8f72b01c, want.f5);
  const body = concatBytes(...tlvParts);

  const hdr = new Uint8Array(12);
  putU32be(hdr, 0, 1);
  putU32be(hdr, 4, 0x30392033);
  putU32be(hdr, 8, body.byteLength);
  let plain = concatBytes(hdr, body);
  if (plain.byteLength % 16 !== 0) {
    plain = concatBytes(plain, new Uint8Array(16 - (plain.byteLength % 16)));
  }

  const kTrue = wrapperDeriveAesKey(ca60);
  const ctParts: Uint8Array[] = [];
  let prev = iv;
  for (let off = 0; off < plain.byteLength; off += 16) {
    const xored = new Uint8Array(16);
    for (let j = 0; j < 16; j++) xored[j] = plain[off + j]! ^ prev[j]!;
    const blk = aesEcbEncrypt(kTrue, xored);
    ctParts.push(blk);
    prev = blk;
  }
  const ct = concatBytes(...ctParts);

  const pktHdr = new Uint8Array(8);
  putU32be(pktHdr, 0, 1);
  putU32be(pktHdr, 4, prefix.byteLength);
  const headerBody = concatBytes(pktHdr, prefix, iv, ct);
  const s1 = sha1(headerBody.subarray(4));
  const encHead = aesEcbEncrypt(ca50, s1.subarray(0, 16));
  const packet = concatBytes(headerBody, encHead, s1.subarray(16, 20));
  return { packet, want };
}

function makeSyntheticJwt(dsid: string, exp: number): string {
  const payload = toB64(utf8(JSON.stringify({ dsid, iat: 1, exp })))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return `e30.${payload}.synthetic`;
}

function makeValidSyntheticSids(): Uint8Array {
  // Valid IC-Info.sids framing: 0x000a0002 + n=1 + 16B ciphertext + pad=1 + 20B tail = 42 bytes
  const buf = new Uint8Array(42);
  buf.set([0x00, 0x0a, 0x00, 0x02, 0x01], 0);
  buf[21] = 1;
  return buf;
}

function makeWrapperFixtureFiles(aid = "0123456789abcdef"): WrapperFileMap {
  const { packet } = buildSyntheticWrapperContainer(aid);
  const accountsDb = buildTestSqliteDb(4096, [
    {
      name: "account",
      ddl: "CREATE TABLE account (dsid INTEGER, storeFront TEXT, accountFlags TEXT, id TEXT, active INTEGER)",
      rows: [{ rowid: 1, vals: [12345, "143462", "{}", "synthetic@example.invalid", 1] }],
    },
  ]);
  const kvsDb = buildTestSqliteDb(4096, [
    {
      name: "value",
      ddl: "CREATE TABLE value (key TEXT, value TEXT)",
      rows: [{ rowid: 1, vals: ["Account.XToken:12345", "x".repeat(52)] }],
    },
  ]);
  const cookiesDb = buildTestSqliteDb(4096, [
    {
      name: "cookies",
      ddl: "CREATE TABLE cookies (name TEXT, value TEXT, domain TEXT, path TEXT, expire_time REAL)",
      rows: [
        { rowid: 1, vals: ["cookie0", "synthetic", ".example.invalid", "/", encodeSqlFloat(0)] },
        { rowid: 2, vals: ["cookie1", "synthetic", ".example.invalid", "/", encodeSqlFloat(-1)] },
        { rowid: 3, vals: ["cookie2", "synthetic", ".example.invalid", "/", encodeSqlFloat(100)] },
        { rowid: 4, vals: ["cookie3", "synthetic", ".example.invalid", "/", encodeSqlFloat(1e11)] },
      ],
    },
  ]);
  return {
    ANDROID_ID: aid,
    STOREFRONT_ID: "143462",
    DEV_TOKEN: makeSyntheticJwt("12345", 4102444800),
    MEDIA_TOKEN: "synthetic-media-token",
    "adi.pb": packet,
    "IC-Info.sids": makeValidSyntheticSids(),
    "mpl_db/accounts.sqlitedb": accountsDb,
    "mpl_db/kvs.sqlitedb": kvsDb,
    "mpl_db/cookies.sqlitedb": cookiesDb,
  };
}

describe("Stage 4B: closed-form wrapper crypto & golden vectors (Hiro/Go parity)", () => {
  it("matches every Hiro/Go golden vector byte-for-byte", () => {
    const vCases: Array<[string, string]> = [
      ["0".repeat(16), "4b2cdedf4dd1aaf0a7de2a37804eb023959e4383"],
      ["f".repeat(16), "502262745d11a05db8717d5328e215b44af2bd33"],
      ["1".repeat(16), "8690b253574b06c5546bcedc5d77628cd4451bcf"],
    ];
    for (const [aid, want] of vCases) {
      expect(toHex(wrapperVFromAid(aid))).toBe(want);
    }
    expect(() => wrapperVFromAid("short")).toThrow();
    expect(() => wrapperVFromAid("z".repeat(16))).toThrow();
    expect(() => wrapperRunFlow(utf8("invalid"), "0".repeat(16))).toThrow();

    const cb1 = fromHex("00112233445566778899aabbccddeeff");
    const cb2 = fromHex("fedcba98765432100123456789abcdef");
    const ca60 = wrapperDeriveCa60(cb1);
    expect(toHex(ca60)).toBe("b4ad5564ca4283b8bbfbd0d26e977941");
    expect(toHex(wrapperDeriveCa60(cb2))).toBe("f1df411b5b3755161e4556f3dae2a836");
    expect(() => wrapperDeriveCa60(utf8("short"))).toThrow();

    const iv = fromHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
    const ct = Uint8Array.from({ length: 48 }, (_, i) => i);
    expect(toHex(wrapperXformCt(ca60, iv, ct))).toBe(
      "dfbdfd9a60222db91a04ef00b7094bbb8308346ed95d4e406d4bf736a6ef5cf6afd5ce5f2d02683e25559fc967cd42ea",
    );

    const st = Uint8Array.from({ length: 319 }, (_, i) => (i * 37 + 11) & 0xff);
    const tb = WRAPPER_TABLES_INIT.slice();
    const bft = wrapperMutateB(st, tb);
    expect(toHex(bft)).toBe("cb2af7c8d63dfe218d8fa4e1d8652aa5");
    expect(toHex(sha256(st))).toBe(
      "3052b01c784c3f66eb2e337880f992416a70ed0a1d5202de063d53f35a77e356",
    );
    expect(toHex(sha256(tb))).toBe(
      "1998c580b0bdc5443f1672965d308874ae114b6a9d6f963484343be9a77f332c",
    );
    expect(toHex(wrapperMixStageC(bft))).toBe("a7aeab0d155d707b2650962cd0b5db15");

    expect(wrapperDiffuseByte(0, 0, 0, 0)).toBe(203);
    expect(wrapperDiffuseByte(255, 255, 255, 255)).toBe(34);
    expect(wrapperDiffuseByte(0x12, 0x34, 0x56, 0x78)).toBe(227);
    expect(wrapperDiffuseByte(0x83, 0x7d, 0x01, 0xfe)).toBe(83);

    const vst = Uint8Array.from({ length: 328 }, (_, i) => (i * 53 + 17) & 0xff);
    const r1 = wrapperMixFirst(vst);
    expect(r1.map((b) => toHex(sha256(b)).slice(0, 16))).toEqual([
      "512a84a7bd6dcb97",
      "fec6b4651e0137af",
      "df7aae478e8c6302",
      "9ec9a7baacf1ab72",
    ]);
    expect(toHex(r1[3])).toBe("6c1e9500576ff21c712aa24d8aa80310f63b811050c2d3e0d050");

    const r2 = wrapperMixSecond(vst);
    expect(r2.map((b) => toHex(sha256(b)).slice(0, 16))).toEqual([
      "11a716a3caa8f68a",
      "8551c3b60682d9ca",
      "88bd3aed58e5ba76",
      "7b3a5449f96e2242",
    ]);
    expect(toHex(r2[3])).toBe("29000000000000000000000000000000fb0c4a5642dc1932e682");
  });

  it("round-trips synthetic container matching Go SHA-256 and rejects tampered tail", () => {
    const aid = "0123456789abcdef";
    const { packet, want } = buildSyntheticWrapperContainer(aid);
    expect(toHex(sha256(packet))).toBe(
      "dee4e07dd40165d15d93fc815a0c0cd09f6933b5d5b7e4841ddb1525a8152b3d",
    );
    const got = wrapperRunFlow(packet, aid);
    expect(got.f1).toBe(want.f1);
    expect(toHex(got.f2)).toBe(toHex(want.f2));
    expect(toHex(got.f3)).toBe(toHex(want.f3));
    expect(toHex(got.f4)).toBe(toHex(want.f4));
    expect(toHex(got.f5)).toBe(toHex(want.f5));

    const tampered = packet.slice();
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
    expect(() => wrapperRunFlow(tampered, aid)).toThrow(/tail verification failed/);
  });
});

describe("Stage 4B: pure-TS SQLite 3 parser (rowid alias, overflow, interior, LE/BE WAL)", () => {
  it("reads interior B-tree, overflow chains, rowid alias, and replays WAL frames safely", () => {
    const bigVal = "A".repeat(1400);
    const rows = Array.from({ length: 25 }, (_, idx) => ({
      rowid: 9000000000 + idx + 1,
      vals: [1, null, idx + 1 === 13 ? bigVal : "short-row"] as TestSqlVal[],
    }));
    const dbBytes = buildTestSqliteDb(512, [
      {
        name: "account",
        ddl: "CREATE TABLE account (active INTEGER DEFAULT 0, dsid INTEGER, payload TEXT, PRIMARY KEY (dsid))",
        rows,
      },
    ]);
    const db = openSqliteReadOnly(dbBytes);
    const got = db.readTableRows("account");
    expect(got).toHaveLength(25);
    expect(got[12]!.dsid).toBe(9000000013);
    expect(got[12]!.payload).toBe(bigVal);

    for (const bigEndian of [false, true]) {
      const emptyMain = buildTestSqliteDb(4096, []);
      const updated = buildTestSqliteDb(4096, [
        {
          name: "value",
          ddl: "CREATE TABLE value (key TEXT, value TEXT, PRIMARY KEY (key))",
          rows: [{ rowid: 1, vals: ["Account.XToken:12345", "z".repeat(52)] }],
        },
      ]);
      const badPage = updated.slice(4096, 8192);
      badPage[0] = 0xff;
      const wal = buildTestWal(4096, bigEndian, 0x11223344, 0x55667788, [
        { pageNum: 1, dbSize: 0, data: updated.subarray(0, 4096) },
        { pageNum: 2, dbSize: 2, data: updated.subarray(4096, 8192) },
        { pageNum: 2, dbSize: 0, data: badPage },
        { pageNum: 2, dbSize: 2, data: badPage, salt1: 0xdeadbeef, salt2: 0xbad00000 },
      ]);
      const wdb = openSqliteReadOnly(emptyMain, wal);
      const wrows = wdb.readTableRows("value");
      expect(wrows).toHaveLength(1);
      expect(wrows[0]!.key).toBe("Account.XToken:12345");
      expect(wrows[0]!.value).toBe("z".repeat(52));
    }
  });
});

describe("Stage 4B: wrapper migration, validation, Manager + EncryptedStateStore + Node dir reader", () => {
  it("validates cookies, CoreData epoch, missing files, expired token warning, and non-leaking DSID mismatch", () => {
    const files = makeWrapperFixtureFiles();
    const data = readWrapperFiles(files, 2000);
    expect(data.dsid).toBe("12345");
    expect(data.warnings).toEqual([]);
    expect(data.cookies).toHaveLength(4);
    expect(data.cookies[0]!.expires).toBeUndefined();
    expect(data.cookies[1]!.expires).toBeUndefined();
    expect(data.cookies[2]!.expires).toBe(978307300);
    expect(data.cookies[3]!.expires).toBe(1e11);

    // Expired DEV_TOKEN emits warning
    const expiredFiles = { ...files, DEV_TOKEN: makeSyntheticJwt("12345", 100) };
    const expiredData = readWrapperFiles(expiredFiles, 200_000);
    expect(expiredData.warnings).toHaveLength(1);
    expect(expiredData.warnings[0]).toMatch(/expired/i);

    // DSID mismatch must fail without leaking either DSID
    const mismatchFiles = { ...files, DEV_TOKEN: makeSyntheticJwt("67890", 4102444800) };
    let mismatchErr = "";
    try {
      readWrapperFiles(mismatchFiles, 2000);
    } catch (err) {
      mismatchErr = (err as Error).message;
    }
    expect(mismatchErr).toMatch(/dsid does not match/);
    expect(mismatchErr).not.toContain("67890");
    expect(mismatchErr).not.toContain("12345");

    // Missing required file must fail
    const missingFiles = { ...files };
    delete missingFiles["mpl_db/kvs.sqlitedb"];
    expect(() => readWrapperFiles(missingFiles, 2000)).toThrow(/incomplete wrapper/);
  });

  it("converts wrapper files end-to-end, imports into Manager with EncryptedStateStore, and reads from Node dir", async () => {
    const files = makeWrapperFixtureFiles();
    const bundle = convertWrapperFiles(files, { nowMs: 2000 });
    expect(bundle.device.android_id).toBe("0123456789abcdef");
    expect(bundle.device.state.profile_data).toHaveLength(120); // 60B hex
    expect(bundle.session.dsid).toBe("12345");
    expect(bundle.session.migration.subscriptionStatusInferred).toBe(true);
    expect(bundle.precheck.state).toBe("active");

    // Write fixture to a temp dir and read back with Node helper readWrapperDirFiles
    const dir = mkdtempSync(join(tmpdir(), "amcore-ts-wrapper-"));
    try {
      mkdirSync(join(dir, "mpl_db"), { recursive: true });
      for (const [rel, val] of Object.entries(files)) {
        writeFileSync(join(dir, rel), typeof val === "string" ? utf8(val) : val);
      }
      const loadedMap = await readWrapperDirFiles(dir);
      const codec = await createAesGcmStorageCodec(new Uint8Array(32).fill(0x55));
      const rawStore = new MemoryStateStore();
      const encStore = new EncryptedStateStore(rawStore, codec);
      const stubHttp: HttpClient = {
        async do() {
          throw new Error("unexpected network call");
        },
      };
      const mgr = await Manager.open({ http: stubHttp, stateStore: encStore });
      const { account } = await mgr.importWrapperFiles(loadedMap, {
        username: "wrapped@example.invalid",
        region: "jp",
        nowMs: 2000,
      });
      expect(account.dsid).toBe("12345");
      expect(account.region).toBe("jp");
      // Verify persisted account is sealed in rawStore
      const rawKeys = await rawStore.list("accounts/");
      expect(rawKeys).toHaveLength(1);
      expect(await rawStore.get(rawKeys[0]!)).toMatch(/^amcore-enc-v1:/);

      // Re-open Manager against EncryptedStateStore and verify ClassicSeedContext auto-bound from hex profile_data + SIDS!
      const mgr2 = await Manager.open({ http: stubHttp, stateStore: encStore });
      const exported = mgr2.exportAccount("wrapped@example.invalid");
      expect(exported.device.state.profile_data).toBe(bundle.device.state.profile_data);
      expect(exported.sids?.byteLength).toBe(42);
      const client2 = mgr2.client("wrapped@example.invalid");
      expect(client2.classicSeedContext.hasAccountMaterial).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
