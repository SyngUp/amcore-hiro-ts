// Pure-TypeScript RFC 8446 TLS 1.3 client over any ByteStream (Wisp TCP or Node socket).
// Uses browser-native WebCrypto (crypto.subtle) for ECDHE P-256, AES-128/256-GCM, HKDF, HMAC,
// and full X.509 + CertificateVerify cryptographic verification.
import { concat } from "../util/bytes.js";
import type { ByteStream } from "./wisp.js";
import {
  parseCertificate,
  pemToDer,
  verifyCertificateChain,
  verifyTls13CertVerify,
  type ParsedCert,
} from "./x509.js";
import { APPLE_ROOT_CAS_PEM, PUBLIC_ROOT_CAS_PEM, isAppleGsaHost } from "./root-cas.js";

const CONTENT_CHANGE_CIPHER_SPEC = 20;
const CONTENT_ALERT = 21;
const CONTENT_HANDSHAKE = 22;
const CONTENT_APPLICATION_DATA = 23;

const HS_CLIENT_HELLO = 1;
const HS_SERVER_HELLO = 2;
const HS_NEW_SESSION_TICKET = 4;
const HS_ENCRYPTED_EXTENSIONS = 8;
const HS_CERTIFICATE = 11;
const HS_CERTIFICATE_VERIFY = 15;
const HS_FINISHED = 20;

const CIPHER_AES_128_GCM_SHA256 = 0x1301;
const CIPHER_AES_256_GCM_SHA384 = 0x1302;
const GROUP_SECP256R1 = 0x0017;

const HRR_RANDOM = new Uint8Array([
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
  0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

interface CipherSpec {
  id: number;
  hash: "SHA-256" | "SHA-384";
  hashLen: number;
  keyLen: number;
  ivLen: number;
}

const CIPHERS: Record<number, CipherSpec> = {
  [CIPHER_AES_128_GCM_SHA256]: {
    id: CIPHER_AES_128_GCM_SHA256,
    hash: "SHA-256",
    hashLen: 32,
    keyLen: 16,
    ivLen: 12,
  },
  [CIPHER_AES_256_GCM_SHA384]: {
    id: CIPHER_AES_256_GCM_SHA384,
    hash: "SHA-384",
    hashLen: 48,
    keyLen: 32,
    ivLen: 12,
  },
};

interface TrafficKeys {
  key: CryptoKey;
  iv: Uint8Array;
  seq: bigint;
}

let cachedPublicRoots: ParsedCert[] | null = null;
let cachedAppleRoots: ParsedCert[] | null = null;

function getTrustedRoots(includeAppleRootCA: boolean): ParsedCert[] {
  if (!cachedPublicRoots) {
    cachedPublicRoots = PUBLIC_ROOT_CAS_PEM.map((pem) => parseCertificate(pemToDer(pem)));
  }
  if (!includeAppleRootCA) return cachedPublicRoots;
  if (!cachedAppleRoots) {
    cachedAppleRoots = APPLE_ROOT_CAS_PEM.map((pem) => parseCertificate(pemToDer(pem)));
  }
  return [...cachedPublicRoots, ...cachedAppleRoots];
}

function u16(v: number): Uint8Array {
  return new Uint8Array([(v >> 8) & 0xff, v & 0xff]);
}

function u24(v: number): Uint8Array {
  return new Uint8Array([(v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff]);
}

function readU16(b: Uint8Array, o: number): number {
  return (b[o]! << 8) | b[o + 1]!;
}

function readU24(b: Uint8Array, o: number): number {
  return (b[o]! << 16) | (b[o + 1]! << 8) | b[o + 2]!;
}

function vec16(data: Uint8Array): Uint8Array {
  return concat(u16(data.byteLength), data);
}

function vec8(data: Uint8Array): Uint8Array {
  return concat(new Uint8Array([data.byteLength]), data);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

async function hashBytes(alg: "SHA-256" | "SHA-384", data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(alg, data as BufferSource));
}

async function hmacBytes(
  alg: "SHA-256" | "SHA-384",
  keyBytes: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes as BufferSource,
    { name: "HMAC", hash: alg },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data as BufferSource));
}

async function hkdfExtract(
  alg: "SHA-256" | "SHA-384",
  salt: Uint8Array,
  ikm: Uint8Array,
): Promise<Uint8Array> {
  return hmacBytes(alg, salt, ikm);
}

async function hkdfExpandLabel(
  alg: "SHA-256" | "SHA-384",
  secret: Uint8Array,
  label: string,
  context: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const fullLabel = new TextEncoder().encode("tls13 " + label);
  const hkdfLabel = concat(u16(length), vec8(fullLabel), vec8(context));
  const hashLen = alg === "SHA-256" ? 32 : 48;
  const blocks = Math.ceil(length / hashLen);
  let prev: Uint8Array = new Uint8Array(0);
  const parts: Uint8Array[] = [];
  for (let i = 1; i <= blocks; i++) {
    prev = await hmacBytes(alg, secret, concat(prev, hkdfLabel, new Uint8Array([i])));
    parts.push(prev);
  }
  return concat(...parts).subarray(0, length);
}

async function deriveSecret(
  spec: CipherSpec,
  secret: Uint8Array,
  label: string,
  transcript: Uint8Array,
): Promise<Uint8Array> {
  const h = await hashBytes(spec.hash, transcript);
  return hkdfExpandLabel(spec.hash, secret, label, h, spec.hashLen);
}

async function makeTrafficKeys(spec: CipherSpec, secret: Uint8Array): Promise<TrafficKeys> {
  const keyRaw = await hkdfExpandLabel(spec.hash, secret, "key", new Uint8Array(0), spec.keyLen);
  const iv = await hkdfExpandLabel(spec.hash, secret, "iv", new Uint8Array(0), spec.ivLen);
  const key = await crypto.subtle.importKey(
    "raw",
    keyRaw as BufferSource,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
  return { key, iv, seq: 0n };
}

function buildNonce(iv: Uint8Array, seq: bigint): Uint8Array {
  const nonce = iv.slice();
  const dv = new DataView(nonce.buffer, nonce.byteOffset + nonce.byteLength - 8, 8);
  const hi = Number((seq >> 32n) & 0xffffffffn);
  const lo = Number(seq & 0xffffffffn);
  dv.setUint32(0, dv.getUint32(0, false) ^ hi, false);
  dv.setUint32(4, dv.getUint32(4, false) ^ lo, false);
  return nonce;
}

async function encryptRecord(
  keys: TrafficKeys,
  innerType: number,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const inner = concat(plaintext, new Uint8Array([innerType]));
  const ciphertextLen = inner.byteLength + 16;
  const aad = new Uint8Array([
    CONTENT_APPLICATION_DATA,
    0x03,
    0x03,
    (ciphertextLen >> 8) & 0xff,
    ciphertextLen & 0xff,
  ]);
  const nonce = buildNonce(keys.iv, keys.seq++);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
      keys.key,
      inner as BufferSource,
    ),
  );
  return concat(aad, ct);
}

async function decryptRecord(
  keys: TrafficKeys,
  recordHeader: Uint8Array,
  ciphertext: Uint8Array,
): Promise<{ contentType: number; data: Uint8Array }> {
  const nonce = buildNonce(keys.iv, keys.seq++);
  const pt = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce as BufferSource,
        additionalData: recordHeader as BufferSource,
        tagLength: 128,
      },
      keys.key,
      ciphertext as BufferSource,
    ),
  );
  let end = pt.byteLength - 1;
  while (end >= 0 && pt[end] === 0) end--;
  if (end < 0) throw new Error("tls13: decrypted record has no inner content type");
  return { contentType: pt[end]!, data: pt.subarray(0, end) };
}

function buildExtension(type: number, body: Uint8Array): Uint8Array {
  return concat(u16(type), vec16(body));
}

function buildClientHello(hostname: string, pubKeyRaw: Uint8Array, sessionId: Uint8Array): Uint8Array {
  const random = crypto.getRandomValues(new Uint8Array(32));
  const cipherSuites = concat(u16(CIPHER_AES_128_GCM_SHA256), u16(CIPHER_AES_256_GCM_SHA384));

  const hostBytes = new TextEncoder().encode(hostname);
  const sniEntry = concat(new Uint8Array([0x00]), vec16(hostBytes));
  const extSni = buildExtension(0x0000, vec16(sniEntry));

  const extGroups = buildExtension(0x000a, vec16(u16(GROUP_SECP256R1)));

  const sigAlgs = concat(
    u16(0x0804), // rsa_pss_rsae_sha256
    u16(0x0805), // rsa_pss_rsae_sha384
    u16(0x0806), // rsa_pss_rsae_sha512
    u16(0x0403), // ecdsa_secp256r1_sha256
    u16(0x0503), // ecdsa_secp384r1_sha384
    u16(0x0401), // rsa_pkcs1_sha256
    u16(0x0501), // rsa_pkcs1_sha384
  );
  const extSigAlgs = buildExtension(0x000d, vec16(sigAlgs));

  const alpnProto = vec8(new TextEncoder().encode("http/1.1"));
  const extAlpn = buildExtension(0x0010, vec16(alpnProto));

  const extSupportedVersions = buildExtension(0x002b, vec8(u16(0x0304)));

  const keyShareEntry = concat(u16(GROUP_SECP256R1), vec16(pubKeyRaw));
  const extKeyShare = buildExtension(0x0033, vec16(keyShareEntry));

  const extensions = concat(
    extSni,
    extGroups,
    extSigAlgs,
    extAlpn,
    extSupportedVersions,
    extKeyShare,
  );

  const body = concat(
    new Uint8Array([0x03, 0x03]), // legacy_version = TLS 1.2
    random,
    vec8(sessionId),
    vec16(cipherSuites),
    new Uint8Array([0x01, 0x00]), // legacy_compression_methods = [null]
    vec16(extensions),
  );
  return concat(new Uint8Array([HS_CLIENT_HELLO]), u24(body.byteLength), body);
}

function wrapPlainRecord(contentType: number, legacyVer: [number, number], payload: Uint8Array): Uint8Array {
  return concat(
    new Uint8Array([contentType, legacyVer[0], legacyVer[1]]),
    u16(payload.byteLength),
    payload,
  );
}

class StreamReader {
  private buf: Uint8Array = new Uint8Array(0);
  private eof = false;

  private readonly raw: ByteStream;

  constructor(raw: ByteStream) {
    this.raw = raw;
  }

  async readExact(n: number): Promise<Uint8Array> {
    while (this.buf.byteLength < n) {
      if (this.eof) throw new Error("tls13: unexpected EOF while reading record");
      const chunk = await this.raw.read();
      if (chunk === null) {
        this.eof = true;
        throw new Error("tls13: connection closed unexpectedly");
      }
      if (chunk.byteLength > 0) {
        this.buf = concat(this.buf, chunk);
      }
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readRecord(): Promise<{ type: number; header: Uint8Array; payload: Uint8Array } | null> {
    while (this.buf.byteLength < 5) {
      if (this.eof) return null;
      const chunk = await this.raw.read();
      if (chunk === null) {
        this.eof = true;
        if (this.buf.byteLength === 0) return null;
        throw new Error("tls13: truncated TLS record header at EOF");
      }
      if (chunk.byteLength > 0) {
        this.buf = concat(this.buf, chunk);
      }
    }
    const header = this.buf.subarray(0, 5);
    const type = header[0]!;
    const len = readU16(header, 3);
    if (len > 18432) throw new Error(`tls13: record too large (${len})`);
    this.buf = this.buf.subarray(5);
    const payload = await this.readExact(len);
    return { type, header, payload };
  }
}

function parseServerHello(body: Uint8Array): {
  cipherSuite: number;
  serverPubKey: Uint8Array;
  isHRR: boolean;
} {
  let off = 2; // legacy_version
  const random = body.subarray(off, off + 32);
  off += 32;
  const isHRR = bytesEqual(random, HRR_RANDOM);
  const sessLen = body[off++]!;
  off += sessLen;
  const cipherSuite = readU16(body, off);
  off += 2;
  off += 1; // legacy_compression_method
  const extEnd = off + 2 + readU16(body, off);
  off += 2;

  let supportedVersion = 0;
  let serverPubKey: Uint8Array | null = null;
  while (off + 4 <= extEnd) {
    const extType = readU16(body, off);
    const extLen = readU16(body, off + 2);
    const extVal = body.subarray(off + 4, off + 4 + extLen);
    off += 4 + extLen;
    if (extType === 0x002b && extLen === 2) {
      supportedVersion = readU16(extVal, 0);
    } else if (extType === 0x0033 && extLen >= 4) {
      const group = readU16(extVal, 0);
      const keyLen = readU16(extVal, 2);
      if (group === GROUP_SECP256R1 && extLen >= 4 + keyLen) {
        serverPubKey = extVal.subarray(4, 4 + keyLen);
      }
    }
  }
  if (supportedVersion !== 0x0304) {
    throw new Error(`tls13: server did not negotiate TLS 1.3 (version=0x${supportedVersion.toString(16)})`);
  }
  if (!isHRR && !serverPubKey) {
    throw new Error("tls13: ServerHello missing secp256r1 key_share");
  }
  return { cipherSuite, serverPubKey: serverPubKey ?? new Uint8Array(0), isHRR };
}

function parseCertificateMessage(body: Uint8Array): Uint8Array[] {
  const ctxLen = body[0]!;
  let off = 1 + ctxLen;
  const listLen = readU24(body, off);
  off += 3;
  const end = off + listLen;
  const certs: Uint8Array[] = [];
  while (off + 3 <= end) {
    const certLen = readU24(body, off);
    off += 3;
    certs.push(body.subarray(off, off + certLen).slice());
    off += certLen;
    const extLen = readU16(body, off);
    off += 2 + extLen;
  }
  return certs;
}

export interface TlsConnectOptions {
  includeAppleRootCA?: boolean;
}

export class Tls13Stream implements ByteStream {
  private closed = false;

  private readonly raw: ByteStream;
  private readonly reader: StreamReader;
  private readonly clientAppKeys: TrafficKeys;
  private readonly serverAppKeys: TrafficKeys;

  private constructor(
    raw: ByteStream,
    reader: StreamReader,
    clientAppKeys: TrafficKeys,
    serverAppKeys: TrafficKeys,
  ) {
    this.raw = raw;
    this.reader = reader;
    this.clientAppKeys = clientAppKeys;
    this.serverAppKeys = serverAppKeys;
  }

  static async connect(
    raw: ByteStream,
    hostname: string,
    opts: TlsConnectOptions = {},
  ): Promise<Tls13Stream> {
    const reader = new StreamReader(raw);

    // 1. Generate ephemeral ECDHE P-256 keypair and send ClientHello
    const ecdhPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    );
    const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ecdhPair.publicKey));
    const sessionId = crypto.getRandomValues(new Uint8Array(32));
    const clientHello = buildClientHello(hostname, clientPubRaw, sessionId);
    await raw.write(wrapPlainRecord(CONTENT_HANDSHAKE, [0x03, 0x01], clientHello));

    // 2. Read plaintext ServerHello
    let hsPlainBuf: Uint8Array = new Uint8Array(0);
    const readPlainHandshake = async (): Promise<{ type: number; full: Uint8Array; body: Uint8Array }> => {
      while (hsPlainBuf.byteLength < 4 || hsPlainBuf.byteLength < 4 + readU24(hsPlainBuf, 1)) {
        const rec = await reader.readRecord();
        if (!rec) throw new Error("tls13: EOF waiting for ServerHello");
        if (rec.type === CONTENT_CHANGE_CIPHER_SPEC) continue;
        if (rec.type === CONTENT_ALERT) {
          throw new Error(`tls13: alert during handshake (level=${rec.payload[0]} desc=${rec.payload[1]})`);
        }
        if (rec.type !== CONTENT_HANDSHAKE) {
          throw new Error(`tls13: unexpected record type ${rec.type} before ServerHello`);
        }
        hsPlainBuf = concat(hsPlainBuf, rec.payload);
      }
      const len = readU24(hsPlainBuf, 1);
      const full = hsPlainBuf.subarray(0, 4 + len);
      hsPlainBuf = hsPlainBuf.subarray(4 + len);
      return { type: full[0]!, full, body: full.subarray(4) };
    };

    const shMsg = await readPlainHandshake();
    if (shMsg.type !== HS_SERVER_HELLO) {
      throw new Error(`tls13: expected ServerHello (2), got ${shMsg.type}`);
    }
    const sh = parseServerHello(shMsg.body);
    if (sh.isHRR) {
      throw new Error("tls13: server requested HelloRetryRequest for unsupported group");
    }
    const spec = CIPHERS[sh.cipherSuite];
    if (!spec) {
      throw new Error(`tls13: unsupported cipher suite 0x${sh.cipherSuite.toString(16)}`);
    }

    // 3. Derive ECDHE shared secret & TLS 1.3 handshake traffic keys
    const serverPubKey = await crypto.subtle.importKey(
      "raw",
      sh.serverPubKey as BufferSource,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    const sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "ECDH", public: serverPubKey }, ecdhPair.privateKey, 256),
    );

    const zero = new Uint8Array(spec.hashLen);
    const earlySecret = await hkdfExtract(spec.hash, zero, zero);
    const derivedEarly = await deriveSecret(spec, earlySecret, "derived", new Uint8Array(0));
    const handshakeSecret = await hkdfExtract(spec.hash, derivedEarly, sharedSecret);

    let transcript = concat(clientHello, shMsg.full);
    const clientHsSecret = await deriveSecret(spec, handshakeSecret, "c hs traffic", transcript);
    const serverHsSecret = await deriveSecret(spec, handshakeSecret, "s hs traffic", transcript);
    const clientHsKeys = await makeTrafficKeys(spec, clientHsSecret);
    const serverHsKeys = await makeTrafficKeys(spec, serverHsSecret);

    // 4. Read encrypted handshake messages: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let hsEncBuf: Uint8Array = new Uint8Array(0);
    const readEncryptedHandshake = async (): Promise<{ type: number; full: Uint8Array; body: Uint8Array }> => {
      while (hsEncBuf.byteLength < 4 || hsEncBuf.byteLength < 4 + readU24(hsEncBuf, 1)) {
        const rec = await reader.readRecord();
        if (!rec) throw new Error("tls13: EOF during encrypted handshake");
        if (rec.type === CONTENT_CHANGE_CIPHER_SPEC) continue;
        if (rec.type === CONTENT_ALERT) {
          throw new Error(`tls13: plaintext alert (level=${rec.payload[0]} desc=${rec.payload[1]})`);
        }
        if (rec.type !== CONTENT_APPLICATION_DATA) {
          throw new Error(`tls13: unexpected record type ${rec.type} during encrypted handshake`);
        }
        const dec = await decryptRecord(serverHsKeys, rec.header, rec.payload);
        if (dec.contentType === CONTENT_ALERT) {
          throw new Error(`tls13: encrypted alert (level=${dec.data[0]} desc=${dec.data[1]})`);
        }
        if (dec.contentType !== CONTENT_HANDSHAKE) {
          throw new Error(`tls13: unexpected inner type ${dec.contentType} during handshake`);
        }
        hsEncBuf = concat(hsEncBuf, dec.data);
      }
      const len = readU24(hsEncBuf, 1);
      const full = hsEncBuf.subarray(0, 4 + len);
      hsEncBuf = hsEncBuf.subarray(4 + len);
      return { type: full[0]!, full, body: full.subarray(4) };
    };

    const trustedRoots = getTrustedRoots(opts.includeAppleRootCA ?? isAppleGsaHost(hostname));
    let leafCert: ParsedCert | null = null;
    let certVerified = false;

    for (;;) {
      const msg = await readEncryptedHandshake();
      if (msg.type === HS_ENCRYPTED_EXTENSIONS) {
        transcript = concat(transcript, msg.full);
        continue;
      }
      if (msg.type === HS_CERTIFICATE) {
        const certs = parseCertificateMessage(msg.body);
        leafCert = await verifyCertificateChain(certs, hostname, trustedRoots);
        transcript = concat(transcript, msg.full);
        continue;
      }
      if (msg.type === HS_CERTIFICATE_VERIFY) {
        if (!leafCert) throw new Error("tls13: CertificateVerify received before Certificate");
        const scheme = readU16(msg.body, 0);
        const sigLen = readU16(msg.body, 2);
        const sig = msg.body.subarray(4, 4 + sigLen);
        const th = await hashBytes(spec.hash, transcript);
        const ok = await verifyTls13CertVerify(leafCert, scheme, th, sig);
        if (!ok) throw new Error(`tls13: CertificateVerify signature invalid for ${hostname}`);
        certVerified = true;
        transcript = concat(transcript, msg.full);
        continue;
      }
      if (msg.type === HS_FINISHED) {
        if (!certVerified) throw new Error("tls13: server Finished before CertificateVerify");
        const finishedKey = await hkdfExpandLabel(
          spec.hash,
          serverHsSecret,
          "finished",
          new Uint8Array(0),
          spec.hashLen,
        );
        const expectedMac = await hmacBytes(spec.hash, finishedKey, await hashBytes(spec.hash, transcript));
        if (!bytesEqual(expectedMac, msg.body)) {
          throw new Error("tls13: server Finished verify_data mismatch");
        }
        transcript = concat(transcript, msg.full);
        break;
      }
      throw new Error(`tls13: unexpected handshake message type ${msg.type}`);
    }

    // 5. Derive application traffic keys & send client Finished
    const derivedHs = await deriveSecret(spec, handshakeSecret, "derived", new Uint8Array(0));
    const masterSecret = await hkdfExtract(spec.hash, derivedHs, zero);
    const clientAppSecret = await deriveSecret(spec, masterSecret, "c ap traffic", transcript);
    const serverAppSecret = await deriveSecret(spec, masterSecret, "s ap traffic", transcript);

    const clientFinishedKey = await hkdfExpandLabel(
      spec.hash,
      clientHsSecret,
      "finished",
      new Uint8Array(0),
      spec.hashLen,
    );
    const clientVerifyData = await hmacBytes(
      spec.hash,
      clientFinishedKey,
      await hashBytes(spec.hash, transcript),
    );
    const clientFinishedMsg = concat(
      new Uint8Array([HS_FINISHED]),
      u24(clientVerifyData.byteLength),
      clientVerifyData,
    );

    const encClientFinished = await encryptRecord(clientHsKeys, CONTENT_HANDSHAKE, clientFinishedMsg);
    await raw.write(encClientFinished);

    const clientAppKeys = await makeTrafficKeys(spec, clientAppSecret);
    const serverAppKeys = await makeTrafficKeys(spec, serverAppSecret);
    return new Tls13Stream(raw, reader, clientAppKeys, serverAppKeys);
  }

  async read(): Promise<Uint8Array | null> {
    if (this.closed) return null;
    for (;;) {
      const rec = await this.reader.readRecord();
      if (!rec) {
        this.closed = true;
        return null;
      }
      if (rec.type === CONTENT_CHANGE_CIPHER_SPEC) continue;
      if (rec.type === CONTENT_ALERT) {
        if (rec.payload[1] === 0) {
          this.closed = true;
          return null;
        }
        throw new Error(`tls13: alert (level=${rec.payload[0]} desc=${rec.payload[1]})`);
      }
      if (rec.type !== CONTENT_APPLICATION_DATA) {
        throw new Error(`tls13: unexpected post-handshake record type ${rec.type}`);
      }
      const dec = await decryptRecord(this.serverAppKeys, rec.header, rec.payload);
      if (dec.contentType === CONTENT_APPLICATION_DATA) {
        if (dec.data.byteLength > 0) return dec.data;
        continue;
      }
      if (dec.contentType === CONTENT_HANDSHAKE) {
        // Ignore post-handshake messages such as NewSessionTicket (4)
        if (dec.data[0] === HS_NEW_SESSION_TICKET || dec.data.byteLength > 0) continue;
      }
      if (dec.contentType === CONTENT_ALERT) {
        // close_notify (desc=0) is clean EOF
        if (dec.data[1] === 0) {
          this.closed = true;
          return null;
        }
        throw new Error(`tls13: encrypted alert (level=${dec.data[0]} desc=${dec.data[1]})`);
      }
    }
  }

  async write(chunk: Uint8Array): Promise<void> {
    if (this.closed) throw new Error("tls13: stream is closed");
    const MAX_PLAINTEXT = 16384;
    for (let off = 0; off < chunk.byteLength; off += MAX_PLAINTEXT) {
      const slice = chunk.subarray(off, Math.min(chunk.byteLength, off + MAX_PLAINTEXT));
      const rec = await encryptRecord(this.clientAppKeys, CONTENT_APPLICATION_DATA, slice);
      await this.raw.write(rec);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.raw.close();
  }
}
