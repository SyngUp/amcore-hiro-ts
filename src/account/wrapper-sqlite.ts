// Strictly zero-dependency pure-TS read-only SQLite 3 parser (port of amcore-hiro-go/account/wrapper_sqlite.go).
// Supports WAL replay (LE & BE), overflow page chains, interior/leaf table B-trees,
// INTEGER PRIMARY KEY rowid aliases, and UTF-8 / UTF-16LE / UTF-16BE text decoding.

import { u16be, u32be, u32le } from "../util/bytes.js";

const SQLITE_HEADER_MAGIC = "SQLite format 3\x00";
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });
const UTF16LE_DECODER = new TextDecoder("utf-16le", { fatal: false });
const UTF16BE_DECODER = new TextDecoder("utf-16be", { fatal: false });

export type SqliteValue = null | number | bigint | string | Uint8Array;
export type SqliteRow = Record<string, SqliteValue>;

interface SqliteRawRow {
  rowid: bigint;
  values: SqliteValue[];
}

export function walChecksumBytes(
  data: Uint8Array,
  s0In: number,
  s1In: number,
  bigEndian: boolean,
): [number, number] {
  let s0 = s0In >>> 0;
  let s1 = s1In >>> 0;
  for (let i = 0; i + 8 <= data.byteLength; i += 8) {
    const x0 = bigEndian ? u32be(data, i) : u32le(data, i);
    const x1 = bigEndian ? u32be(data, i + 4) : u32le(data, i + 4);
    s0 = (s0 + x0 + s1) >>> 0;
    s1 = (s1 + x1 + s0) >>> 0;
  }
  return [s0, s1];
}

function hasMagic(buf: Uint8Array): boolean {
  if (buf.byteLength < 100) return false;
  for (let i = 0; i < 16; i++) {
    if (buf[i] !== SQLITE_HEADER_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

function readSqliteVarint(b: Uint8Array, start = 0): { value: bigint; bytesRead: number } {
  if (start >= b.byteLength) throw new Error("sqlite: truncated varint");
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    if (start + i >= b.byteLength) throw new Error("sqlite: truncated varint");
    const c = b[start + i]!;
    v = (v << 7n) | BigInt(c & 0x7f);
    if ((c & 0x80) === 0) return { value: v, bytesRead: i + 1 };
  }
  if (start + 9 > b.byteLength) throw new Error("sqlite: truncated 9-byte varint");
  v = (v << 8n) | BigInt(b[start + 8]!);
  return { value: v, bytesRead: 9 };
}

function toSignedInt(val: bigint, bits: number): number | bigint {
  const signBit = 1n << BigInt(bits - 1);
  const mask = 1n << BigInt(bits);
  const signed = val >= signBit ? val - mask : val;
  if (signed >= BigInt(Number.MIN_SAFE_INTEGER) && signed <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(signed);
  }
  return signed;
}

export function sqliteAsInt(v: SqliteValue | undefined): number | null {
  if (typeof v === "number" && Number.isInteger(v)) return v;
  if (typeof v === "bigint") {
    if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(v);
  }
  return null;
}

export function sqliteRowField(row: SqliteRow, name: string): { value: SqliteValue; found: boolean } {
  if (Object.prototype.hasOwnProperty.call(row, name)) {
    return { value: row[name]!, found: true };
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(row)) {
    if (k.toLowerCase() === lower) return { value: v, found: true };
  }
  return { value: null, found: false };
}

export function sqliteHasColumns(cols: readonly string[], ...required: string[]): boolean {
  const lowerSet = new Set(cols.map((c) => c.toLowerCase()));
  return required.every((req) => lowerSet.has(req.toLowerCase()));
}

export class SqliteReadOnlyDb {
  private readonly mainData: Uint8Array;
  private readonly pageSize: number;
  private readonly usableSize: number;
  private readonly encoding: number;
  private pageCount: number;
  private walPages: Map<number, Uint8Array> | null = null;

  constructor(mainData: Uint8Array, walData?: Uint8Array) {
    if (!hasMagic(mainData)) throw new Error("sqlite: invalid database header");
    let pageSize = u16be(mainData, 16);
    if (pageSize === 1) pageSize = 65536;
    if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) !== 0) {
      throw new Error(`sqlite: invalid page size ${pageSize}`);
    }
    if (mainData.byteLength < pageSize) throw new Error("sqlite: truncated first page");

    let pageCount = u32be(mainData, 28);
    if (pageCount === 0) pageCount = Math.floor(mainData.byteLength / pageSize);

    this.mainData = mainData;
    this.pageSize = pageSize;
    this.pageCount = pageCount;

    if (walData && walData.byteLength > 0) {
      this.loadWal(walData);
    }

    const page1 = this.page(1);
    if (!hasMagic(page1)) throw new Error("sqlite: invalid effective page 1 header");
    const reserved = page1[20]!;
    if (reserved >= pageSize - 35) throw new Error("sqlite: invalid reserved page space");
    this.usableSize = pageSize - reserved;
    const enc = u32be(page1, 56);
    this.encoding = enc === 0 ? 1 : enc;
  }

  private loadWal(wal: Uint8Array): void {
    if (wal.byteLength < 32) return;
    const magic = u32be(wal, 0);
    let bigEndian: boolean;
    if (magic === 0x377f0682) bigEndian = false;
    else if (magic === 0x377f0683) bigEndian = true;
    else return;

    const format = u32be(wal, 4);
    if (format !== 3007000) throw new Error(`sqlite: unsupported wal format ${format}`);
    const walPageSize = u32be(wal, 8);
    if (walPageSize !== this.pageSize) {
      throw new Error(`sqlite: wal page size ${walPageSize} != db page size ${this.pageSize}`);
    }
    const salt1 = u32be(wal, 16);
    const salt2 = u32be(wal, 20);
    const hdrSum1 = u32be(wal, 24);
    const hdrSum2 = u32be(wal, 28);
    let [s0, s1] = walChecksumBytes(wal.subarray(0, 24), 0, 0, bigEndian);
    if (s0 !== hdrSum1 || s1 !== hdrSum2) return;

    const frameSize = 24 + this.pageSize;
    const committed = new Map<number, Uint8Array>();
    const pending = new Map<number, Uint8Array>();

    for (let off = 32; off + frameSize <= wal.byteLength; off += frameSize) {
      const hdr = wal.subarray(off, off + 24);
      const pgNum = u32be(hdr, 0);
      const dbSize = u32be(hdr, 4);
      const fSalt1 = u32be(hdr, 8);
      const fSalt2 = u32be(hdr, 12);
      if (fSalt1 !== salt1 || fSalt2 !== salt2) break;
      const fSum1 = u32be(hdr, 16);
      const fSum2 = u32be(hdr, 20);
      const pageData = wal.subarray(off + 24, off + frameSize);

      let [ns0, ns1] = walChecksumBytes(hdr.subarray(0, 8), s0, s1, bigEndian);
      [ns0, ns1] = walChecksumBytes(pageData, ns0, ns1, bigEndian);
      if (ns0 !== fSum1 || ns1 !== fSum2) break;
      s0 = ns0;
      s1 = ns1;
      if (pgNum === 0) break;
      pending.set(pgNum, pageData);
      if (dbSize > 0) {
        for (const [p, data] of pending) committed.set(p, data);
        pending.clear();
        this.pageCount = dbSize;
        for (const p of [...committed.keys()]) {
          if (p > dbSize) committed.delete(p);
        }
      }
    }
    if (committed.size > 0) this.walPages = committed;
  }

  private page(pgNum: number): Uint8Array {
    if (pgNum <= 0) throw new Error("sqlite: invalid page 0");
    if (this.walPages) {
      const p = this.walPages.get(pgNum);
      if (p) return p;
    }
    const off = (pgNum - 1) * this.pageSize;
    const end = off + this.pageSize;
    if (off < 0 || end > this.mainData.byteLength) {
      throw new Error(`sqlite: page ${pgNum} out of range (pageCount=${this.pageCount})`);
    }
    return this.mainData.subarray(off, end);
  }

  readTableRows(tableName: string): SqliteRow[] {
    return this.readTableRowsWithColumns(tableName).rows;
  }

  readTableRowsWithColumns(tableName: string): { rows: SqliteRow[]; columns: string[] } {
    const masterRows = this.scanTableBTree(1);
    let rootPage = 0;
    let ddl = "";
    let found = false;
    const target = tableName.toLowerCase();
    for (const r of masterRows) {
      if (r.values.length < 5) continue;
      const typ = typeof r.values[0] === "string" ? r.values[0] : "";
      const name = typeof r.values[1] === "string" ? r.values[1] : "";
      if (typ.toLowerCase() === "table" && name.toLowerCase() === target) {
        const rp = sqliteAsInt(r.values[3]);
        if (rp === null || rp <= 0 || rp > 0xffffffff) {
          throw new Error(`sqlite: invalid rootpage for table "${tableName}"`);
        }
        rootPage = rp;
        ddl = typeof r.values[4] === "string" ? r.values[4] : "";
        found = true;
        break;
      }
    }
    if (!found) throw new Error(`sqlite: table "${tableName}" not found`);

    const { columns, rowidAlias } = parseSqliteCreateTable(ddl);
    const rawRows = this.scanTableBTree(rootPage);
    const rows: SqliteRow[] = [];
    for (const r of rawRows) {
      const rowMap: SqliteRow = {};
      for (let i = 0; i < columns.length; i++) {
        const col = columns[i]!;
        let val: SqliteValue = i < r.values.length ? r.values[i]! : null;
        if (i === rowidAlias && val === null) {
          val =
            r.rowid >= BigInt(Number.MIN_SAFE_INTEGER) && r.rowid <= BigInt(Number.MAX_SAFE_INTEGER)
              ? Number(r.rowid)
              : r.rowid;
        }
        rowMap[col] = val;
      }
      rows.push(rowMap);
    }
    return { rows, columns };
  }

  private scanTableBTree(rootPage: number): SqliteRawRow[] {
    const visited = new Set<number>();
    const out: SqliteRawRow[] = [];
    this.walkTableBTree(rootPage, 0, visited, out);
    return out;
  }

  private walkTableBTree(
    pgNum: number,
    depth: number,
    visited: Set<number>,
    out: SqliteRawRow[],
  ): void {
    if (depth > 64) throw new Error("sqlite: btree depth exceeded");
    if (visited.has(pgNum)) throw new Error(`sqlite: cycle detected at page ${pgNum}`);
    visited.add(pgNum);

    const pg = this.page(pgNum);
    const hdrOff = pgNum === 1 ? 100 : 0;
    if (hdrOff + 8 > pg.byteLength) throw new Error("sqlite: truncated btree page header");
    const pageType = pg[hdrOff]!;
    const cellCount = u16be(pg, hdrOff + 3);

    if (pageType === 0x05) {
      if (hdrOff + 12 + cellCount * 2 > pg.byteLength) {
        throw new Error("sqlite: truncated interior page cell pointers");
      }
      const rightMost = u32be(pg, hdrOff + 8);
      const ptrBase = hdrOff + 12;
      for (let i = 0; i < cellCount; i++) {
        const cellOff = u16be(pg, ptrBase + i * 2);
        if (cellOff + 4 > pg.byteLength) throw new Error("sqlite: interior cell out of bounds");
        const leftChild = u32be(pg, cellOff);
        this.walkTableBTree(leftChild, depth + 1, visited, out);
      }
      this.walkTableBTree(rightMost, depth + 1, visited, out);
      return;
    }

    if (pageType === 0x0d) {
      if (hdrOff + 8 + cellCount * 2 > pg.byteLength) {
        throw new Error("sqlite: truncated leaf page cell pointers");
      }
      const ptrBase = hdrOff + 8;
      for (let i = 0; i < cellCount; i++) {
        const cellOff = u16be(pg, ptrBase + i * 2);
        if (cellOff < hdrOff + 8 + cellCount * 2 || cellOff >= this.usableSize) {
          throw new Error("sqlite: leaf cell offset out of bounds");
        }
        out.push(this.readTableLeafCell(pg, cellOff));
      }
      return;
    }

    throw new Error(`sqlite: unsupported btree page type 0x${pageType.toString(16)}`);
  }

  private readTableLeafCell(pg: Uint8Array, cellOff: number): SqliteRawRow {
    const pSize = readSqliteVarint(pg, cellOff);
    if (pSize.value > 64n * 1024n * 1024n) throw new Error("sqlite: cell payload too large");
    const payloadSize = Number(pSize.value);
    let pos = cellOff + pSize.bytesRead;

    const rowidV = readSqliteVarint(pg, pos);
    pos += rowidV.bytesRead;
    const rowid = BigInt.asIntN(64, rowidV.value);

    const u = this.usableSize;
    const x = u - 35;
    const m = Math.floor(((u - 12) * 32) / 255) - 23;
    let localSize = payloadSize;
    let hasOverflow = false;
    if (payloadSize > x) {
      hasOverflow = true;
      const k = m + ((payloadSize - m) % (u - 4));
      localSize = k <= x ? k : m;
    }
    if (pos + localSize > u) {
      throw new Error("sqlite: local cell payload exceeds usable page size");
    }

    let payload: Uint8Array;
    if (!hasOverflow) {
      payload = pg.subarray(pos, pos + localSize);
    } else {
      if (pos + localSize + 4 > u) throw new Error("sqlite: missing overflow page pointer");
      payload = new Uint8Array(payloadSize);
      payload.set(pg.subarray(pos, pos + localSize), 0);
      let written = localSize;
      let ovfPage = u32be(pg, pos + localSize);
      const seenOvf = new Set<number>();
      while (written < payloadSize) {
        if (ovfPage === 0) throw new Error("sqlite: truncated overflow chain");
        if (seenOvf.has(ovfPage)) throw new Error("sqlite: cycle in overflow chain");
        seenOvf.add(ovfPage);
        const opg = this.page(ovfPage);
        ovfPage = u32be(opg, 0);
        const chunk = Math.min(u - 4, payloadSize - written);
        payload.set(opg.subarray(4, 4 + chunk), written);
        written += chunk;
      }
    }

    return { rowid, values: this.decodeRecord(payload) };
  }

  private decodeRecord(payload: Uint8Array): SqliteValue[] {
    const hdr = readSqliteVarint(payload, 0);
    if (hdr.value < BigInt(hdr.bytesRead) || hdr.value > BigInt(payload.byteLength)) {
      throw new Error("sqlite: invalid record header size");
    }
    const hdrSize = Number(hdr.value);
    const serialTypes: number[] = [];
    let pos = hdr.bytesRead;
    while (pos < hdrSize) {
      const st = readSqliteVarint(payload, pos);
      serialTypes.push(Number(st.value));
      pos += st.bytesRead;
    }

    let bodyPos = hdrSize;
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const vals: SqliteValue[] = new Array(serialTypes.length);
    for (let i = 0; i < serialTypes.length; i++) {
      const st = serialTypes[i]!;
      if (st === 0) {
        vals[i] = null;
      } else if (st === 1) {
        if (bodyPos + 1 > payload.byteLength) throw new Error("sqlite: truncated int8");
        vals[i] = view.getInt8(bodyPos);
        bodyPos += 1;
      } else if (st === 2) {
        if (bodyPos + 2 > payload.byteLength) throw new Error("sqlite: truncated int16");
        vals[i] = view.getInt16(bodyPos, false);
        bodyPos += 2;
      } else if (st === 3) {
        if (bodyPos + 3 > payload.byteLength) throw new Error("sqlite: truncated int24");
        const v = (payload[bodyPos]! << 24) | (payload[bodyPos + 1]! << 16) | (payload[bodyPos + 2]! << 8);
        vals[i] = v >> 8;
        bodyPos += 3;
      } else if (st === 4) {
        if (bodyPos + 4 > payload.byteLength) throw new Error("sqlite: truncated int32");
        vals[i] = view.getInt32(bodyPos, false);
        bodyPos += 4;
      } else if (st === 5) {
        if (bodyPos + 6 > payload.byteLength) throw new Error("sqlite: truncated int48");
        let u = 0n;
        for (let k = 0; k < 6; k++) u = (u << 8n) | BigInt(payload[bodyPos + k]!);
        vals[i] = toSignedInt(u, 48);
        bodyPos += 6;
      } else if (st === 6) {
        if (bodyPos + 8 > payload.byteLength) throw new Error("sqlite: truncated int64");
        const u = view.getBigUint64(bodyPos, false);
        vals[i] = toSignedInt(u, 64);
        bodyPos += 8;
      } else if (st === 7) {
        if (bodyPos + 8 > payload.byteLength) throw new Error("sqlite: truncated float64");
        vals[i] = view.getFloat64(bodyPos, false);
        bodyPos += 8;
      } else if (st === 8) {
        vals[i] = 0;
      } else if (st === 9) {
        vals[i] = 1;
      } else if (st === 10 || st === 11) {
        throw new Error(`sqlite: reserved serial type ${st}`);
      } else if (st >= 12 && st % 2 === 0) {
        const sz = (st - 12) / 2;
        if (bodyPos + sz > payload.byteLength) throw new Error("sqlite: truncated blob");
        vals[i] = payload.slice(bodyPos, bodyPos + sz);
        bodyPos += sz;
      } else {
        const sz = (st - 13) / 2;
        if (bodyPos + sz > payload.byteLength) throw new Error("sqlite: truncated text");
        vals[i] = this.decodeText(payload.subarray(bodyPos, bodyPos + sz));
        bodyPos += sz;
      }
    }
    return vals;
  }

  private decodeText(raw: Uint8Array): string {
    if (this.encoding === 2) return UTF16LE_DECODER.decode(raw);
    if (this.encoding === 3) return UTF16BE_DECODER.decode(raw);
    return UTF8_DECODER.decode(raw);
  }
}

export function openSqliteReadOnly(mainData: Uint8Array, walData?: Uint8Array): SqliteReadOnlyDb {
  return new SqliteReadOnlyDb(mainData, walData);
}

const COLUMN_CONSTRAINT_STARTS = new Set([
  "CONSTRAINT",
  "PRIMARY",
  "NOT",
  "NULL",
  "UNIQUE",
  "CHECK",
  "DEFAULT",
  "COLLATE",
  "REFERENCES",
  "GENERATED",
  "AS",
]);

function findMatchingParen(s: string, openIdx: number): number {
  let depth = 0;
  let quote = "";
  for (let i = openIdx; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (quote === "[") {
        if (c === "]") quote = "";
      } else if (c === quote) {
        if (i + 1 < s.length && s[i + 1] === quote) {
          i++;
          continue;
        }
        quote = "";
      }
      continue;
    }
    if (c === "'" || c === '"' || c === "`" || c === "[") quote = c;
    else if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitSqlTopLevel(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote = "";
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (quote === "[") {
        if (c === "]") quote = "";
      } else if (c === quote) {
        if (i + 1 < s.length && s[i + 1] === quote) {
          i++;
          continue;
        }
        quote = "";
      }
      continue;
    }
    if (c === "'" || c === '"' || c === "`" || c === "[") quote = c;
    else if (c === "(") depth++;
    else if (c === ")") {
      if (depth > 0) depth--;
    } else if (c === "," && depth === 0) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out;
}

function tokenizeSqlClause(s: string): string[] {
  const toks: string[] = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && (s[i] === " " || s[i] === "\t" || s[i] === "\r" || s[i] === "\n")) i++;
    if (i >= s.length) break;
    const c = s[i]!;
    if (c === "(") {
      const end = findMatchingParen(s, i);
      if (end < 0) {
        toks.push(s.slice(i));
        break;
      }
      toks.push(s.slice(i, end + 1));
      i = end + 1;
      continue;
    }
    if (c === '"' || c === "`" || c === "'") {
      const start = i++;
      while (i < s.length) {
        if (s[i] === c) {
          if (i + 1 < s.length && s[i + 1] === c) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      toks.push(s.slice(start, i));
      continue;
    }
    if (c === "[") {
      const start = i++;
      while (i < s.length && s[i] !== "]") i++;
      if (i < s.length) i++;
      toks.push(s.slice(start, i));
      continue;
    }
    const start = i;
    while (
      i < s.length &&
      s[i] !== " " &&
      s[i] !== "\t" &&
      s[i] !== "\r" &&
      s[i] !== "\n" &&
      s[i] !== "(" &&
      s[i] !== ")"
    ) {
      i++;
    }
    if (i === start) {
      i++;
      continue;
    }
    toks.push(s.slice(start, i));
  }
  return toks;
}

function unquoteSqlIdent(tok: string): string {
  if (tok.length >= 2) {
    const first = tok[0]!;
    const last = tok[tok.length - 1]!;
    if ((first === '"' || first === "`" || first === "'") && last === first) {
      return tok.slice(1, -1).split(first + first).join(first);
    }
    if (first === "[" && last === "]") return tok.slice(1, -1);
  }
  return tok;
}

export function parseSqliteCreateTable(ddl: string): { columns: string[]; rowidAlias: number } {
  let rowidAlias = -1;
  const start = ddl.indexOf("(");
  if (start < 0) throw new Error("missing column list");
  const end = findMatchingParen(ddl, start);
  if (end < 0) throw new Error("unclosed column list");
  const tail = ddl.slice(end + 1).toUpperCase();
  if (tail.includes("WITHOUT") && tail.includes("ROWID")) {
    throw new Error("WITHOUT ROWID tables are not supported");
  }

  const body = ddl.slice(start + 1, end);
  const items = splitSqlTopLevel(body);
  const columns: string[] = [];
  const colTypes: string[] = [];
  const tablePkCols: string[] = [];

  for (const rawItem of items) {
    const item = rawItem.trim();
    if (!item) continue;
    let toks = tokenizeSqlClause(item);
    if (toks.length === 0) continue;
    let upper0 = toks[0]!.toUpperCase();
    if (upper0 === "CONSTRAINT" && toks.length >= 3) {
      toks = toks.slice(2);
      upper0 = toks[0]!.toUpperCase();
    }
    if (upper0 === "PRIMARY") {
      if (toks.length >= 2 && toks[1]!.toUpperCase() === "KEY") {
        const lp = item.indexOf("(");
        if (lp >= 0) {
          const rp = findMatchingParen(item, lp);
          if (rp > lp) {
            for (const part of splitSqlTopLevel(item.slice(lp + 1, rp))) {
              const pt = tokenizeSqlClause(part);
              if (pt.length > 0) tablePkCols.push(unquoteSqlIdent(pt[0]!));
            }
          }
        }
      }
      continue;
    }
    if (upper0 === "UNIQUE" || upper0 === "CHECK" || upper0 === "FOREIGN") continue;

    const colName = unquoteSqlIdent(toks[0]!);
    const colIdx = columns.length;
    columns.push(colName);

    const typeToks: string[] = [];
    let isInlinePk = false;
    let isDescPk = false;
    for (let i = 1; i < toks.length; i++) {
      const u = toks[i]!.toUpperCase();
      if (COLUMN_CONSTRAINT_STARTS.has(u)) {
        for (let j = i; j < toks.length; j++) {
          if (
            toks[j]!.toUpperCase() === "PRIMARY" &&
            j + 1 < toks.length &&
            toks[j + 1]!.toUpperCase() === "KEY"
          ) {
            isInlinePk = true;
            if (j + 2 < toks.length && toks[j + 2]!.toUpperCase() === "DESC") isDescPk = true;
          }
        }
        break;
      }
      typeToks.push(u);
    }
    const declaredType = typeToks.join(" ");
    colTypes.push(declaredType);
    if (isInlinePk && !isDescPk && declaredType === "INTEGER") rowidAlias = colIdx;
  }

  if (rowidAlias < 0 && tablePkCols.length === 1) {
    const pkTarget = tablePkCols[0]!.toLowerCase();
    for (let i = 0; i < columns.length; i++) {
      if (columns[i]!.toLowerCase() === pkTarget && colTypes[i] === "INTEGER") {
        rowidAlias = i;
        break;
      }
    }
  }
  if (columns.length === 0) throw new Error("no columns parsed from CREATE TABLE");
  return { columns, rowidAlias };
}
