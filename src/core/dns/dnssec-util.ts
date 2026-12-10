/**
 * DNSSEC helpers for explaining failures: key tags, DS digests (so a report can say
 * "add this DS at your registrar"), algorithm tables, BIP 353's algorithm rules,
 * RRSIG dates and the bytes an RRSIG signs. None of this decides validity; dnssec-prover does.
 */
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384 } from '@noble/hashes/sha2.js';
import { toHex } from '../encoding/bytes.js';
import { fail } from '../errors.js';
import {
  canonicalRdata,
  labelsToWire,
  nameLabels,
  nameToWire,
  type ResourceRecord
} from './wire.js';

// ---------------------------------------------------------------------------
// IANA tables
// ---------------------------------------------------------------------------

/** DNSSEC algorithm numbers (IANA "DNS Security Algorithm Numbers"). */
export const ALGORITHMS: Readonly<Record<number, string>> = {
  1: 'RSAMD5',
  3: 'DSA',
  5: 'RSASHA1',
  6: 'DSA-NSEC3-SHA1',
  7: 'RSASHA1-NSEC3-SHA1',
  8: 'RSASHA256',
  10: 'RSASHA512',
  12: 'ECC-GOST',
  13: 'ECDSAP256SHA256',
  14: 'ECDSAP384SHA384',
  15: 'ED25519',
  16: 'ED448',
  17: 'SM2SM3',
  23: 'ECC-GOST12',
  252: 'INDIRECT',
  253: 'PRIVATEDNS',
  254: 'PRIVATEOID'
};

/** DS digest types (IANA "Delegation Signer (DS) Resource Record Type Digest Algorithms"). */
export const DIGEST_TYPES: Readonly<Record<number, string>> = {
  1: 'SHA-1',
  2: 'SHA-256',
  3: 'GOST R 34.11-94',
  4: 'SHA-384',
  5: 'GOST R 34.11-2012',
  6: 'SM3'
};

export function algorithmName(algorithm: number): string {
  return ALGORITHMS[algorithm] ?? `algorithm ${algorithm}`;
}

export function digestTypeName(digestType: number): string {
  return DIGEST_TYPES[digestType] ?? `digest type ${digestType}`;
}

/** RSA-based algorithms, whose key size BIP 353 limits. */
export const RSA_ALGORITHMS: readonly number[] = [1, 5, 7, 8, 10];

/** Signature algorithms that hash with SHA-1, banned by BIP 353. */
export const SHA1_ALGORITHMS: readonly number[] = [5, 7];

/** BIP 353's minimum RSA modulus size. */
export const MIN_RSA_BITS = 1024;

// ---------------------------------------------------------------------------
// DNSKEY helpers
// ---------------------------------------------------------------------------

/** Key tag of a DNSKEY (RFC 4034 Appendix B), from its wire rdata. */
export function keyTag(dnskeyRdata: Uint8Array): number {
  if (dnskeyRdata.length < 4) fail('A DNSKEY record is too short.');
  if (dnskeyRdata[3] === 1) {
    // RSA/MD5 (Appendix B.1): bits 16..31 counting from the end of the modulus.
    const n = dnskeyRdata.length;
    if (n < 7) fail('An RSA/MD5 DNSKEY record is too short.');
    return (dnskeyRdata[n - 3]! << 8) | dnskeyRdata[n - 2]!;
  }
  let ac = 0;
  for (let i = 0; i < dnskeyRdata.length; i++) {
    ac += i & 1 ? dnskeyRdata[i]! : dnskeyRdata[i]! << 8;
  }
  ac += (ac >>> 16) & 0xffff;
  return ac & 0xffff;
}

/**
 * Size in bits of an RSA public key's modulus (RFC 3110 §2), from the DNSKEY public key
 * field (not the whole rdata). Undefined when the field is malformed.
 */
export function rsaKeyBits(publicKey: Uint8Array): number | undefined {
  if (publicKey.length < 1) return undefined;
  let expLen = publicKey[0]!;
  let off = 1;
  if (expLen === 0) {
    if (publicKey.length < 3) return undefined;
    expLen = (publicKey[1]! << 8) | publicKey[2]!;
    off = 3;
  }
  off += expLen;
  if (off >= publicKey.length) return undefined;
  while (off < publicKey.length && publicKey[off] === 0) off++;
  if (off === publicKey.length) return 0;
  const lead = publicKey[off]!;
  return (publicKey.length - off - 1) * 8 + (32 - Math.clz32(lead));
}

/**
 * True when BIP 353 forbids this algorithm: SHA-1 signatures (algorithms 5 and 7), or
 * an RSA key shorter than 1024 bits. Pass `keyBits` for RSA keys (see `rsaKeyBits`).
 */
export function isBannedByBip353(algorithm: number, keyBits?: number): boolean {
  if (SHA1_ALGORITHMS.includes(algorithm)) return true;
  if (RSA_ALGORITHMS.includes(algorithm) && keyBits !== undefined && keyBits < MIN_RSA_BITS) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// DS records
// ---------------------------------------------------------------------------

const DIGESTS: Readonly<Record<number, (data: Uint8Array) => Uint8Array>> = {
  1: sha1,
  2: sha256,
  4: sha384
};

/** Digest types `dsDigest` can compute. */
export const SUPPORTED_DIGEST_TYPES: readonly number[] = [1, 2, 4];

/**
 * DS digest (RFC 4034 §5.1.4): hash of the canonical owner name followed by the DNSKEY
 * rdata. Undefined for digest types other than 1 (SHA-1), 2 (SHA-256) and 4 (SHA-384).
 */
export function dsDigest(
  ownerName: string,
  dnskeyRdata: Uint8Array,
  digestType: number
): Uint8Array | undefined {
  const hash = DIGESTS[digestType];
  if (!hash) return undefined;
  const owner = nameToWire(ownerName, { canonical: true });
  const data = new Uint8Array(owner.length + dnskeyRdata.length);
  data.set(owner, 0);
  data.set(dnskeyRdata, owner.length);
  return hash(data);
}

export interface DsValue {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: Uint8Array;
}

/** The DS a parent should publish for this key. Digest type defaults to 2 (SHA-256). */
export function dsFor(ownerName: string, dnskeyRdata: Uint8Array, digestType = 2): DsValue {
  const digest = dsDigest(ownerName, dnskeyRdata, digestType);
  if (!digest) fail(`satprobe can't compute DS digest type ${digestType}.`);
  if (dnskeyRdata.length < 4) fail('A DNSKEY record is too short.');
  return { keyTag: keyTag(dnskeyRdata), algorithm: dnskeyRdata[3]!, digestType, digest };
}

/**
 * True when `ds` points at this key: same key tag and algorithm, and the digest
 * matches. Undefined when the digest type can't be computed here.
 */
export function dsMatchesKey(
  ds: DsValue,
  ownerName: string,
  dnskeyRdata: Uint8Array
): boolean | undefined {
  const digest = dsDigest(ownerName, dnskeyRdata, ds.digestType);
  if (!digest) return undefined;
  if (dnskeyRdata.length < 4) return false;
  if (ds.keyTag !== keyTag(dnskeyRdata) || ds.algorithm !== dnskeyRdata[3]) return false;
  if (digest.length !== ds.digest.length) return false;
  for (let i = 0; i < digest.length; i++) if (digest[i] !== ds.digest[i]) return false;
  return true;
}

/** Presentation form, as registrars ask for it: `2371 13 2 9F1C…E04A` (uppercase hex). */
export function formatDs(ds: DsValue): string {
  return `${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${toHex(ds.digest).toUpperCase()}`;
}

// ---------------------------------------------------------------------------
// RRSIG times (RFC 4034 §3.1.5, serial-number arithmetic from RFC 1982)
// ---------------------------------------------------------------------------

const TWO32 = 2 ** 32;
const HALF = 2 ** 31;

/**
 * Compares two 32-bit serial-number times. Returns -1, 0 or 1, or undefined when they
 * are exactly 2^31 apart (RFC 1982 leaves that case undefined).
 */
export function serialCompare(a: number, b: number): -1 | 0 | 1 | undefined {
  const d = (((b - a) % TWO32) + TWO32) % TWO32;
  if (d === 0) return 0;
  if (d === HALF) return undefined;
  return d < HALF ? -1 : 1;
}

/**
 * Turns an RRSIG time field into Unix seconds: the moment with those low 32 bits that is
 * closest to `now` (Unix seconds). Works across the 2106 wrap.
 */
export function serialToUnix(serial: number, now: number): number {
  const base = Math.floor(now);
  const d = (((serial - base) % TWO32) + TWO32) % TWO32;
  return base + (d >= HALF ? d - TWO32 : d);
}

export type SignatureStatus = 'valid' | 'not-yet-valid' | 'expired' | 'ends-before-start';

export interface SignatureWindow {
  status: SignatureStatus;
  /** Unix seconds. */
  inception: number;
  expiration: number;
}

/**
 * Where `now` (Unix seconds) falls in an RRSIG's validity window. Both ends are
 * inclusive (RFC 4035 §5.3.1).
 */
export function signatureWindow(
  rrsig: { inception: number; expiration: number },
  now: number
): SignatureWindow {
  const inception = serialToUnix(rrsig.inception, now);
  const expiration = serialToUnix(rrsig.expiration, now);
  let status: SignatureStatus;
  if (expiration < inception) status = 'ends-before-start';
  else if (now < inception) status = 'not-yet-valid';
  else if (now > expiration) status = 'expired';
  else status = 'valid';
  return { status, inception, expiration };
}

// ---------------------------------------------------------------------------
// Signed data (RFC 4034 §3.1.8.1, RFC 4035 §5.3.2)
// ---------------------------------------------------------------------------

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

/**
 * Whether an RRSIG came from a wildcard: its label count is lower than the owner name's
 * (RFC 4035 §5.3.4). The owner's leftmost `*` label is not counted.
 */
export function isWildcardExpansion(ownerName: string, rrsigLabels: number): boolean {
  const labels = nameLabels(ownerName);
  const first = labels[0];
  const count =
    first && first.length === 1 && first[0] === 0x2a ? labels.length - 1 : labels.length;
  return rrsigLabels < count;
}

/**
 * The bytes `rrsig` signs over `rrset`: the RRSIG rdata without the signature, then each
 * record in canonical form and order, duplicates removed, TTLs set to the original TTL.
 * For a wildcard answer the owner becomes `*.` plus the RRSIG's label count of labels.
 */
export function signedData(rrsig: ResourceRecord, rrset: readonly ResourceRecord[]): Uint8Array {
  const sig = rrsig.data;
  if (sig.type !== 'RRSIG') fail('signedData needs an RRSIG record.');
  if (rrset.length === 0) fail('signedData needs at least one record.');

  const canon = canonicalRdata(rrsig);
  const prefix = canon.subarray(0, canon.length - sig.signature.length);

  const first = rrset[0]!;
  let ownerLabels = nameLabels(first.name);
  if (isWildcardExpansion(first.name, sig.labels)) {
    ownerLabels = [Uint8Array.of(0x2a), ...ownerLabels.slice(ownerLabels.length - sig.labels)];
  } else if (sig.labels > ownerLabels.length) {
    fail('The RRSIG claims more labels than its owner name has.');
  }
  const owner = labelsToWire(ownerLabels, true);

  const rdatas = rrset.map(canonicalRdata).sort(compareBytes);
  const unique = rdatas.filter((r, i) => i === 0 || compareBytes(r, rdatas[i - 1]!) !== 0);

  const fixed = 10;
  const total = prefix.length + unique.reduce((n, r) => n + owner.length + fixed + r.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  out.set(prefix, 0);
  let off = prefix.length;
  for (const r of unique) {
    out.set(owner, off);
    off += owner.length;
    view.setUint16(off, sig.typeCovered);
    view.setUint16(off + 2, first.class);
    view.setUint32(off + 4, sig.originalTtl);
    view.setUint16(off + 8, r.length);
    off += fixed;
    out.set(r, off);
    off += r.length;
  }
  return out;
}
