// Pure-TypeScript DER ASN.1 + X.509 certificate chain & TLS 1.3 CertificateVerify verifier
// backed by browser-native WebCrypto (crypto.subtle).
import { concat, fromB64, fromUtf8, utf8 } from "../util/bytes.js";

interface DerNode {
  tag: number;
  start: number;
  headerEnd: number;
  end: number;
  bytes: Uint8Array; // full TLV bytes
  value: Uint8Array; // content bytes
}

function readDer(buf: Uint8Array, offset: number): DerNode {
  if (offset >= buf.length) throw new Error("x509: unexpected EOF in DER");
  const tag = buf[offset]!;
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error("x509: truncated DER length");
  const lenByte = buf[pos++]!;
  let len = 0;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const count = lenByte & 0x7f;
    if (count === 0 || count > 4 || pos + count > buf.length) {
      throw new Error("x509: unsupported DER length encoding");
    }
    for (let i = 0; i < count; i++) {
      len = (len << 8) | buf[pos++]!;
    }
  }
  const end = pos + len;
  if (end > buf.length) throw new Error("x509: DER element exceeds buffer");
  return {
    tag,
    start: offset,
    headerEnd: pos,
    end,
    bytes: buf.subarray(offset, end),
    value: buf.subarray(pos, end),
  };
}

function readDerChildren(node: DerNode): DerNode[] {
  const out: DerNode[] = [];
  let pos = 0;
  while (pos < node.value.length) {
    const child = readDer(node.value, pos);
    out.push(child);
    pos = child.end;
  }
  return out;
}

function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const first = bytes[0]!;
  const arcs: number[] = [Math.floor(first / 40), first % 40];
  let acc = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i]!;
    acc = (acc << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(acc);
      acc = 0;
    }
  }
  return arcs.join(".");
}

function parseAsn1Time(node: DerNode): number {
  const s = fromUtf8(node.value);
  if (node.tag === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const yy = Number(s.slice(0, 2));
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Date.UTC(
      year,
      Number(s.slice(2, 4)) - 1,
      Number(s.slice(4, 6)),
      Number(s.slice(6, 8)),
      Number(s.slice(8, 10)),
      Number(s.slice(10, 12)),
    );
  }
  if (node.tag === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    return Date.UTC(
      Number(s.slice(0, 4)),
      Number(s.slice(4, 6)) - 1,
      Number(s.slice(6, 8)),
      Number(s.slice(8, 10)),
      Number(s.slice(10, 12)),
      Number(s.slice(12, 14)),
    );
  }
  throw new Error(`x509: unsupported time tag 0x${node.tag.toString(16)}`);
}

export interface ParsedCert {
  der: Uint8Array;
  tbsBytes: Uint8Array;
  sigAlgOid: string;
  sigAlgNode: DerNode;
  sigBytes: Uint8Array;
  issuerBytes: Uint8Array;
  subjectBytes: Uint8Array;
  notBeforeMs: number;
  notAfterMs: number;
  spkiBytes: Uint8Array;
  keyAlgOid: string;
  ecCurveOid?: string;
  sanDnsNames: string[];
  commonNames: string[];
  isCA: boolean;
}

export function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return fromB64(body);
}

function extractCommonNames(nameNode: DerNode): string[] {
  const cns: string[] = [];
  for (const rdn of readDerChildren(nameNode)) {
    for (const atv of readDerChildren(rdn)) {
      const parts = readDerChildren(atv);
      if (parts.length >= 2 && parts[0]!.tag === 0x06 && decodeOid(parts[0]!.value) === "2.5.4.3") {
        cns.push(fromUtf8(parts[1]!.value));
      }
    }
  }
  return cns;
}

export function parseCertificate(der: Uint8Array): ParsedCert {
  const root = readDer(der, 0);
  if (root.tag !== 0x30) throw new Error("x509: certificate is not a SEQUENCE");
  const top = readDerChildren(root);
  if (top.length < 3) throw new Error("x509: truncated certificate SEQUENCE");

  const tbs = top[0]!;
  const sigAlgNode = top[1]!;
  const sigBitStr = top[2]!;
  if (sigBitStr.tag !== 0x03 || sigBitStr.value.length < 1) {
    throw new Error("x509: invalid signatureValue BIT STRING");
  }
  const sigBytes = sigBitStr.value.subarray(1); // skip unused-bits byte

  const sigAlgChildren = readDerChildren(sigAlgNode);
  const sigAlgOid = sigAlgChildren[0]?.tag === 0x06 ? decodeOid(sigAlgChildren[0].value) : "";

  const tbsChildren = readDerChildren(tbs);
  let idx = 0;
  // Optional version [0] EXPLICIT
  if (tbsChildren[idx]?.tag === 0xa0) idx++;
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  const issuer = tbsChildren[idx + 2]!;
  const validity = tbsChildren[idx + 3]!;
  const subject = tbsChildren[idx + 4]!;
  const spki = tbsChildren[idx + 5]!;
  if (!issuer || !validity || !subject || !spki) {
    throw new Error("x509: missing core TBSCertificate fields");
  }

  const valChildren = readDerChildren(validity);
  const notBeforeMs = parseAsn1Time(valChildren[0]!);
  const notAfterMs = parseAsn1Time(valChildren[1]!);

  const spkiChildren = readDerChildren(spki);
  const spkiAlgChildren = readDerChildren(spkiChildren[0]!);
  const keyAlgOid = spkiAlgChildren[0]?.tag === 0x06 ? decodeOid(spkiAlgChildren[0].value) : "";
  const ecCurveOid =
    spkiAlgChildren[1]?.tag === 0x06 ? decodeOid(spkiAlgChildren[1].value) : undefined;

  const sanDnsNames: string[] = [];
  let isCA = false;

  // Scan optional [3] EXPLICIT extensions
  for (let i = idx + 6; i < tbsChildren.length; i++) {
    const field = tbsChildren[i]!;
    if (field.tag !== 0xa3) continue;
    const extSeq = readDer(field.value, 0);
    for (const ext of readDerChildren(extSeq)) {
      const parts = readDerChildren(ext);
      if (parts.length < 2 || parts[0]!.tag !== 0x06) continue;
      const oid = decodeOid(parts[0]!.value);
      const octets = parts[parts.length - 1]!;
      if (octets.tag !== 0x04) continue;

      if (oid === "2.5.29.17") {
        // SubjectAltName SEQUENCE of GeneralName
        const gnSeq = readDer(octets.value, 0);
        for (const gn of readDerChildren(gnSeq)) {
          if (gn.tag === 0x82) {
            // dNSName [2] IA5String
            sanDnsNames.push(fromUtf8(gn.value).toLowerCase());
          }
        }
      } else if (oid === "2.5.29.19") {
        // BasicConstraints SEQUENCE { cA BOOLEAN DEFAULT FALSE, ... }
        const bcSeq = readDer(octets.value, 0);
        const bcParts = readDerChildren(bcSeq);
        if (bcParts[0]?.tag === 0x01 && bcParts[0].value[0] !== 0) {
          isCA = true;
        }
      }
    }
  }

  return {
    der,
    tbsBytes: tbs.bytes,
    sigAlgOid,
    sigAlgNode,
    sigBytes,
    issuerBytes: issuer.bytes,
    subjectBytes: subject.bytes,
    notBeforeMs,
    notAfterMs,
    spkiBytes: spki.bytes,
    keyAlgOid,
    ecCurveOid,
    sanDnsNames,
    commonNames: extractCommonNames(subject),
    isCA,
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function matchHostname(hostname: string, cert: ParsedCert): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  const patterns =
    cert.sanDnsNames.length > 0
      ? cert.sanDnsNames
      : cert.commonNames.map((s) => s.toLowerCase());

  for (const pat of patterns) {
    const p = pat.replace(/\.$/, "");
    if (p === host) return true;
    if (p.startsWith("*.")) {
      const suffix = p.slice(1); // ".itunes.apple.com"
      if (host.endsWith(suffix)) {
        const prefix = host.slice(0, host.length - suffix.length);
        if (prefix.length > 0 && !prefix.includes(".")) return true;
      }
    }
  }
  return false;
}

/** Convert ASN.1 DER ECDSA signature SEQUENCE { INTEGER r, INTEGER s } -> raw fixed-width r||s. */
function derEcdsaToRaw(derSig: Uint8Array, partLen: number): Uint8Array {
  const seq = readDer(derSig, 0);
  if (seq.tag !== 0x30) throw new Error("x509: ECDSA signature is not a SEQUENCE");
  const parts = readDerChildren(seq);
  if (parts.length !== 2 || parts[0]!.tag !== 0x02 || parts[1]!.tag !== 0x02) {
    throw new Error("x509: invalid ECDSA signature integers");
  }
  const out = new Uint8Array(partLen * 2);
  for (let i = 0; i < 2; i++) {
    let v = parts[i]!.value;
    while (v.length > partLen && v[0] === 0) v = v.subarray(1);
    if (v.length > partLen) throw new Error("x509: ECDSA integer exceeds curve size");
    out.set(v, i * partLen + (partLen - v.length));
  }
  return out;
}

function namedCurveFromOid(oid?: string): { curve: "P-256" | "P-384"; partLen: number } {
  if (oid === "1.2.840.10045.3.1.7") return { curve: "P-256", partLen: 32 };
  if (oid === "1.3.132.0.34") return { curve: "P-384", partLen: 48 };
  throw new Error(`x509: unsupported EC curve OID ${oid ?? "(none)"}`);
}

function parseRsaPssHash(sigAlgNode: DerNode): { hash: "SHA-256" | "SHA-384" | "SHA-512"; saltLength: number } {
  // Default per RFC 4055 is SHA-1, but modern certs encode [0] HashAlgorithm inside params SEQUENCE
  const top = readDerChildren(sigAlgNode);
  let hash: "SHA-256" | "SHA-384" | "SHA-512" = "SHA-256";
  let saltLength = 32;
  if (top[1]?.tag === 0x30) {
    for (const field of readDerChildren(top[1])) {
      if (field.tag === 0xa0) {
        const algSeq = readDer(field.value, 0);
        const oidNode = readDerChildren(algSeq)[0];
        if (oidNode?.tag === 0x06) {
          const oid = decodeOid(oidNode.value);
          if (oid === "2.16.840.1.101.3.4.2.1") {
            hash = "SHA-256";
            saltLength = 32;
          } else if (oid === "2.16.840.1.101.3.4.2.2") {
            hash = "SHA-384";
            saltLength = 48;
          } else if (oid === "2.16.840.1.101.3.4.2.3") {
            hash = "SHA-512";
            saltLength = 64;
          }
        }
      } else if (field.tag === 0xa2) {
        const intNode = readDer(field.value, 0);
        if (intNode.tag === 0x02) {
          let v = 0;
          for (const b of intNode.value) v = (v << 8) | b;
          saltLength = v;
        }
      }
    }
  }
  return { hash, saltLength };
}

async function verifyCertSignedBy(child: ParsedCert, issuer: ParsedCert): Promise<boolean> {
  const spki = issuer.spkiBytes.slice();
  const tbs = child.tbsBytes.slice();
  const sig = child.sigBytes.slice();

  switch (child.sigAlgOid) {
    case "1.2.840.113549.1.1.11": // sha256WithRSAEncryption
    case "1.2.840.113549.1.1.12": // sha384WithRSAEncryption
    case "1.2.840.113549.1.1.13": { // sha512WithRSAEncryption
      const hash =
        child.sigAlgOid === "1.2.840.113549.1.1.11"
          ? "SHA-256"
          : child.sigAlgOid === "1.2.840.113549.1.1.12"
            ? "SHA-384"
            : "SHA-512";
      const key = await crypto.subtle.importKey(
        "spki",
        spki,
        { name: "RSASSA-PKCS1-v1_5", hash },
        false,
        ["verify"],
      );
      return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, tbs);
    }
    case "1.2.840.113549.1.1.10": { // RSASSA-PSS
      const { hash, saltLength } = parseRsaPssHash(child.sigAlgNode);
      const key = await crypto.subtle.importKey(
        "spki",
        spki,
        { name: "RSA-PSS", hash },
        false,
        ["verify"],
      );
      return crypto.subtle.verify({ name: "RSA-PSS", saltLength }, key, sig, tbs);
    }
    case "1.2.840.10045.4.3.2": // ecdsa-with-SHA256
    case "1.2.840.10045.4.3.3": { // ecdsa-with-SHA384
      const hash = child.sigAlgOid === "1.2.840.10045.4.3.2" ? "SHA-256" : "SHA-384";
      const { curve, partLen } = namedCurveFromOid(issuer.ecCurveOid);
      const key = await crypto.subtle.importKey(
        "spki",
        spki,
        { name: "ECDSA", namedCurve: curve },
        false,
        ["verify"],
      );
      const rawSig = derEcdsaToRaw(sig, partLen);
      return crypto.subtle.verify({ name: "ECDSA", hash }, key, rawSig as BufferSource, tbs);
    }
    default:
      throw new Error(`x509: unsupported certificate signature OID ${child.sigAlgOid}`);
  }
}

export async function verifyCertificateChain(
  chainDer: Uint8Array[],
  hostname: string,
  trustedRoots: ParsedCert[],
  nowMs = Date.now(),
): Promise<ParsedCert> {
  if (chainDer.length === 0) throw new Error("x509: server sent empty certificate chain");
  const chain = chainDer.map(parseCertificate);
  const leaf = chain[0]!;

  if (nowMs < leaf.notBeforeMs || nowMs > leaf.notAfterMs) {
    throw new Error(`x509: leaf certificate expired or not yet valid for ${hostname}`);
  }
  if (!matchHostname(hostname, leaf)) {
    throw new Error(
      `x509: hostname "${hostname}" does not match certificate SANs [${leaf.sanDnsNames.join(", ")}]`,
    );
  }

  let current = leaf;
  const visited = new Set<number>([0]);

  for (let depth = 0; depth < 8; depth++) {
    // 1. Check if current is directly issued by a trusted root anchor
    for (const root of trustedRoots) {
      if (bytesEqual(current.issuerBytes, root.subjectBytes)) {
        if (nowMs < root.notBeforeMs || nowMs > root.notAfterMs) continue;
        const ok = await verifyCertSignedBy(current, root);
        if (ok) return leaf;
      }
    }

    // 2. Otherwise find an intermediate in the server-supplied chain
    let nextIdx = -1;
    for (let i = 1; i < chain.length; i++) {
      if (visited.has(i)) continue;
      const cand = chain[i]!;
      if (!bytesEqual(current.issuerBytes, cand.subjectBytes)) continue;
      if (!cand.isCA) continue;
      if (nowMs < cand.notBeforeMs || nowMs > cand.notAfterMs) continue;
      if (await verifyCertSignedBy(current, cand)) {
        nextIdx = i;
        break;
      }
    }
    if (nextIdx < 0) {
      throw new Error(`x509: unable to verify certificate chain for ${hostname} against trusted roots`);
    }
    visited.add(nextIdx);
    current = chain[nextIdx]!;
  }

  throw new Error(`x509: certificate chain exceeded maximum depth for ${hostname}`);
}

const TLS13_SERVER_CERT_VERIFY_PREFIX = concat(
  new Uint8Array(64).fill(0x20),
  utf8("TLS 1.3, server CertificateVerify\x00"),
);

/** Verify RFC 8446 §4.4.3 server CertificateVerify signature using leaf SPKI. */
export async function verifyTls13CertVerify(
  leaf: ParsedCert,
  scheme: number,
  transcriptHash: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const signedData = concat(TLS13_SERVER_CERT_VERIFY_PREFIX, transcriptHash);
  const spki = leaf.spkiBytes.slice();

  switch (scheme) {
    case 0x0804: // rsa_pss_rsae_sha256
    case 0x0805: // rsa_pss_rsae_sha384
    case 0x0806: { // rsa_pss_rsae_sha512
      const hash = scheme === 0x0804 ? "SHA-256" : scheme === 0x0805 ? "SHA-384" : "SHA-512";
      const saltLength = scheme === 0x0804 ? 32 : scheme === 0x0805 ? 48 : 64;
      const key = await crypto.subtle.importKey("spki", spki, { name: "RSA-PSS", hash }, false, [
        "verify",
      ]);
      return crypto.subtle.verify(
        { name: "RSA-PSS", saltLength },
        key,
        signature.slice(),
        signedData as BufferSource,
      );
    }
    case 0x0403: // ecdsa_secp256r1_sha256
    case 0x0503: { // ecdsa_secp384r1_sha384
      const curve = scheme === 0x0403 ? "P-256" : "P-384";
      const hash = scheme === 0x0403 ? "SHA-256" : "SHA-384";
      const partLen = scheme === 0x0403 ? 32 : 48;
      const key = await crypto.subtle.importKey(
        "spki",
        spki,
        { name: "ECDSA", namedCurve: curve },
        false,
        ["verify"],
      );
      const rawSig = derEcdsaToRaw(signature, partLen);
      return crypto.subtle.verify(
        { name: "ECDSA", hash },
        key,
        rawSig as BufferSource,
        signedData as BufferSource,
      );
    }
    case 0x0401: // rsa_pkcs1_sha256
    case 0x0501: // rsa_pkcs1_sha384
    case 0x0601: { // rsa_pkcs1_sha512
      const hash = scheme === 0x0401 ? "SHA-256" : scheme === 0x0501 ? "SHA-384" : "SHA-512";
      const key = await crypto.subtle.importKey(
        "spki",
        spki,
        { name: "RSASSA-PKCS1-v1_5", hash },
        false,
        ["verify"],
      );
      return crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        signature.slice(),
        signedData as BufferSource,
      );
    }
    default:
      throw new Error(`tls13: unsupported CertificateVerify scheme 0x${scheme.toString(16)}`);
  }
}

function stripLeadingZeros(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  return b.subarray(i);
}

/**
 * Extracts RSA modulus, public exponent, and serial number bytes from a DER X.509 certificate.
 * Used by SAP certificate parsing without external ASN.1/X.509 dependencies.
 */
export function parseCertRsaPublicKeyAndSerial(der: Uint8Array): {
  modulus: Uint8Array;
  exponent: number;
  serial: Uint8Array;
} {
  const root = readDer(der, 0);
  if (root.tag !== 0x30) throw new Error("x509: certificate is not a SEQUENCE");
  const top = readDerChildren(root);
  if (top.length < 1) throw new Error("x509: truncated certificate");

  const tbsChildren = readDerChildren(top[0]!);
  let idx = 0;
  if (tbsChildren[idx]?.tag === 0xa0) idx++;

  const serialNode = tbsChildren[idx];
  const spkiNode = tbsChildren[idx + 5];
  if (!serialNode || serialNode.tag !== 0x02 || !spkiNode || spkiNode.tag !== 0x30) {
    throw new Error("x509: missing serialNumber or SubjectPublicKeyInfo");
  }

  const spkiChildren = readDerChildren(spkiNode);
  const algChildren = readDerChildren(spkiChildren[0]!);
  const keyAlgOid = algChildren[0]?.tag === 0x06 ? decodeOid(algChildren[0].value) : "";
  if (keyAlgOid !== "1.2.840.113549.1.1.1") {
    throw new Error(`x509: expected RSA public key, got OID ${keyAlgOid}`);
  }
  const bitStr = spkiChildren[1];
  if (!bitStr || bitStr.tag !== 0x03 || bitStr.value.length < 2) {
    throw new Error("x509: invalid RSA SubjectPublicKey BIT STRING");
  }
  const rsaSeq = readDer(bitStr.value.subarray(1), 0);
  if (rsaSeq.tag !== 0x30) throw new Error("x509: invalid RSAPublicKey SEQUENCE");
  const rsaParts = readDerChildren(rsaSeq);
  if (rsaParts.length < 2 || rsaParts[0]!.tag !== 0x02 || rsaParts[1]!.tag !== 0x02) {
    throw new Error("x509: invalid RSAPublicKey fields");
  }
  const modRaw = stripLeadingZeros(rsaParts[0]!.value);
  const expRaw = stripLeadingZeros(rsaParts[1]!.value);
  let exponent = 0;
  for (let i = 0; i < expRaw.length; i++) {
    exponent = exponent * 256 + expRaw[i]!;
  }
  return {
    modulus: modRaw,
    exponent,
    serial: stripLeadingZeros(serialNode.value),
  };
}
