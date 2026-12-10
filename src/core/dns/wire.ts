/**
 * DNS wire format (RFC 1035) with EDNS0 (RFC 6891) and the DNSSEC record types
 * (RFC 4034, RFC 5155). Builds queries and reads answers. Everything read here comes from
 * the network, so every length and count is checked against the bytes actually present.
 */
import { fail } from '../errors.js';

// ---------------------------------------------------------------------------
// Type, class and code tables
// ---------------------------------------------------------------------------

export const TYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  DNAME: 39,
  OPT: 41,
  DS: 43,
  RRSIG: 46,
  NSEC: 47,
  DNSKEY: 48,
  NSEC3: 50,
  NSEC3PARAM: 51,
  CDS: 59,
  CDNSKEY: 60,
  HTTPS: 65,
  ANY: 255,
  CAA: 257
} as const;

export type TypeMnemonic = keyof typeof TYPE;

const TYPE_NAMES = new Map<number, string>(Object.entries(TYPE).map(([k, v]) => [v, k]));

/** Mnemonic for a record type, or `TYPE1234` (RFC 3597) when unknown. */
export function typeName(type: number): string {
  return TYPE_NAMES.get(type) ?? `TYPE${type}`;
}

/** Number for a mnemonic (`TXT`, `type16`), or undefined. Case-insensitive. */
export function typeNumber(mnemonic: string): number | undefined {
  const upper = mnemonic.toUpperCase();
  if (upper in TYPE) return TYPE[upper as TypeMnemonic];
  const m = /^TYPE(\d{1,5})$/.exec(upper);
  if (m) {
    const n = Number(m[1]);
    if (n <= 0xffff) return n;
  }
  return undefined;
}

export const CLASS_IN = 1;

const RCODE_NAMES: Record<number, string> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
  6: 'YXDOMAIN',
  7: 'YXRRSET',
  8: 'NXRRSET',
  9: 'NOTAUTH',
  10: 'NOTZONE',
  11: 'DSOTYPENI',
  16: 'BADVERS',
  23: 'BADCOOKIE'
};

/** Mnemonic for a (possibly extended) response code, or `RCODE<n>`. */
export function rcodeName(rcode: number): string {
  return RCODE_NAMES[rcode] ?? `RCODE${rcode}`;
}

/** EDNS option codes satprobe reads. */
export const EDNS_OPTION = { EDE: 15, PADDING: 12, COOKIE: 10 } as const;

/** Extended DNS Error info-codes (RFC 8914 and the IANA registry). */
const EDE_NAMES: Record<number, string> = {
  0: 'Other Error',
  1: 'Unsupported DNSKEY Algorithm',
  2: 'Unsupported DS Digest Type',
  3: 'Stale Answer',
  4: 'Forged Answer',
  5: 'DNSSEC Indeterminate',
  6: 'DNSSEC Bogus',
  7: 'Signature Expired',
  8: 'Signature Not Yet Valid',
  9: 'DNSKEY Missing',
  10: 'RRSIGs Missing',
  11: 'No Zone Key Bit Set',
  12: 'NSEC Missing',
  13: 'Cached Error',
  14: 'Not Ready',
  15: 'Blocked',
  16: 'Censored',
  17: 'Filtered',
  18: 'Prohibited',
  19: 'Stale NXDomain Answer',
  20: 'Not Authoritative',
  21: 'Not Supported',
  22: 'No Reachable Authority',
  23: 'Network Error',
  24: 'Invalid Data',
  25: 'Signature Expired before Valid',
  26: 'Too Early',
  27: 'Unsupported NSEC3 Iterations Value',
  28: 'Unable to conform to policy',
  29: 'Synthesized',
  30: 'Invalid Query Type'
};

/** Name of an Extended DNS Error info-code, or `Unknown error <n>`. */
export function edeName(code: number): string {
  return EDE_NAMES[code] ?? `Unknown error ${code}`;
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** RFC 1035 limits, counted in wire bytes. */
export const MAX_LABEL = 63;
export const MAX_NAME = 255;

/**
 * Names are passed around in presentation form: absolute, ending in `.`, with bytes
 * outside printable ASCII escaped as `\DDD`, and `.` or `\` inside a label as `\.`, `\\`.
 * The root is `.`. Case is kept as received; compare with `nameEquals` or `canonicalName`.
 */
function formatLabel(label: Uint8Array): string {
  let s = '';
  for (const b of label) {
    if (b === 0x2e || b === 0x5c) {
      s += '\\' + String.fromCharCode(b);
    } else if (b > 0x20 && b < 0x7f) {
      s += String.fromCharCode(b);
    } else {
      s += '\\' + String(b).padStart(3, '0');
    }
  }
  return s;
}

/** Presentation form of a list of wire labels (root is `.`). */
export function formatName(labels: readonly Uint8Array[]): string {
  if (labels.length === 0) return '.';
  return labels.map(formatLabel).join('.') + '.';
}

/**
 * Splits a presentation-form name into wire labels. A missing trailing dot is
 * accepted (the name is treated as absolute). Handles `\.`, `\\` and `\DDD` escapes.
 * Only printable ASCII is accepted: convert other characters to punycode first.
 */
export function nameLabels(name: string): Uint8Array[] {
  if (name === '') fail('The DNS name is empty.');
  if (name === '.') return [];
  if (name.length > MAX_NAME * 4) fail('The DNS name is longer than 255 bytes.');
  const labels: Uint8Array[] = [];
  let cur: number[] = [];
  let total = 1; // root byte
  const push = (): void => {
    if (cur.length === 0) fail(`"${name}" has an empty label.`);
    if (cur.length > MAX_LABEL) fail(`A label in "${name}" is longer than 63 bytes.`);
    total += cur.length + 1;
    labels.push(Uint8Array.from(cur));
    cur = [];
  };
  let i = 0;
  while (i < name.length) {
    const c = name.charCodeAt(i);
    if (c === 0x2e) {
      push();
      i++;
      if (i === name.length) break;
      continue;
    }
    if (c === 0x5c) {
      const next = name.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(next)) {
        const v = Number(next);
        if (v > 255) fail(`"${name}" has an escape above \\255.`);
        cur.push(v);
        i += 4;
      } else if (i + 1 < name.length) {
        const e = name.charCodeAt(i + 1);
        if (e > 0x7f) fail(`"${name}" has a non-ASCII character. Convert it to punycode first.`);
        cur.push(e);
        i += 2;
      } else {
        fail(`"${name}" ends with a lone backslash.`);
      }
      continue;
    }
    if (c > 0x7f) fail(`"${name}" has a non-ASCII character. Convert it to punycode first.`);
    if (c > 0x7e || c < 0x21) fail(`"${name}" has a space or control character.`);
    cur.push(c);
    i++;
  }
  if (cur.length > 0) push();
  if (total > MAX_NAME) fail(`"${name}" is longer than 255 bytes in DNS.`);
  return labels;
}

/** Normalises to absolute presentation form, keeping case: `Example.com` → `Example.com.` */
export function absoluteName(name: string): string {
  return formatName(nameLabels(name));
}

function lowerBytes(label: Uint8Array): Uint8Array {
  const out = new Uint8Array(label);
  for (let i = 0; i < out.length; i++) {
    const b = out[i]!;
    if (b >= 0x41 && b <= 0x5a) out[i] = b + 0x20;
  }
  return out;
}

/** Canonical form (RFC 4034 §6.2): absolute, ASCII letters lowercased. */
export function canonicalName(name: string): string {
  return formatName(nameLabels(name).map(lowerBytes));
}

/** Wire form of a name. With `canonical`, ASCII letters are lowercased. */
export function nameToWire(name: string, { canonical = false } = {}): Uint8Array {
  return labelsToWire(nameLabels(name), canonical);
}

/** Wire form of a list of labels, root byte included. With `canonical`, ASCII is lowercased. */
export function labelsToWire(labels: readonly Uint8Array[], canonical = false): Uint8Array {
  const out = new Uint8Array(labels.reduce((n, l) => n + l.length + 1, 1));
  let off = 0;
  for (const l of labels) {
    out[off++] = l.length;
    out.set(canonical ? lowerBytes(l) : l, off);
    off += l.length;
  }
  return out;
}

/** Number of labels, not counting the root (RFC 4034 §3.1.3). `*.a.b.` counts 3. */
export function labelCount(name: string): number {
  return nameLabels(name).length;
}

/** Case-insensitive name comparison. */
export function nameEquals(a: string, b: string): boolean {
  return canonicalName(a) === canonicalName(b);
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

/**
 * Canonical DNS name order (RFC 4034 §6.1): compares labels right to left, each as
 * lowercased bytes, a shorter label sorting first. Returns <0, 0 or >0.
 */
export function compareNames(a: string, b: string): number {
  const la = nameLabels(a).map(lowerBytes).reverse();
  const lb = nameLabels(b).map(lowerBytes).reverse();
  const n = Math.min(la.length, lb.length);
  for (let i = 0; i < n; i++) {
    const c = compareBytes(la[i]!, lb[i]!);
    if (c !== 0) return c;
  }
  return la.length - lb.length;
}

/** True when `name` equals `zone` or sits below it. */
export function isSubdomain(name: string, zone: string): boolean {
  const ln = nameLabels(name).map(lowerBytes);
  const lz = nameLabels(zone).map(lowerBytes);
  if (lz.length > ln.length) return false;
  const skip = ln.length - lz.length;
  for (let i = 0; i < lz.length; i++) if (compareBytes(ln[skip + i]!, lz[i]!) !== 0) return false;
  return true;
}

/** The name one label up: `a.example.com.` → `example.com.`; the root has no parent. */
export function parentName(name: string): string | undefined {
  const labels = nameLabels(name);
  if (labels.length === 0) return undefined;
  return formatName(labels.slice(1));
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

export interface QueryOptions {
  /** Set the EDNS DO bit: ask for RRSIG, NSEC and other DNSSEC records. Default true. */
  dnssecOk?: boolean;
  /** Set the CD bit: return data even when it fails validation. Default true. */
  checkingDisabled?: boolean;
  /** Message ID. Default 0, as RFC 8484 recommends for DoH (better caching). */
  id?: number;
}

/** EDNS0 UDP payload size (DNS Flag Day 2020). DoH ignores it, but it must be set. */
export const EDNS_UDP_SIZE = 1232;

/**
 * Builds a recursive query for `name` (ASCII presentation form; punycode first) with an
 * EDNS0 OPT record.
 */
export function buildQuery(
  name: string,
  type: number | string,
  { dnssecOk = true, checkingDisabled = true, id = 0 }: QueryOptions = {}
): Uint8Array {
  const qtype = typeof type === 'number' ? type : typeNumber(type);
  if (qtype === undefined || !Number.isInteger(qtype) || qtype < 0 || qtype > 0xffff) {
    fail(`"${String(type)}" is not a DNS record type.`);
  }
  if (!Number.isInteger(id) || id < 0 || id > 0xffff) fail('The query ID must fit in 16 bits.');
  const qname = labelsToWire(nameLabels(name), false);
  const out = new Uint8Array(12 + qname.length + 4 + 11);
  const v = new DataView(out.buffer);
  v.setUint16(0, id);
  // QR=0, OPCODE=0, RD=1; CD is bit 4 of the second flag byte.
  out[2] = 0x01;
  out[3] = checkingDisabled ? 0x10 : 0x00;
  v.setUint16(4, 1); // QDCOUNT
  v.setUint16(10, 1); // ARCOUNT: the OPT record
  out.set(qname, 12);
  let off = 12 + qname.length;
  v.setUint16(off, qtype);
  v.setUint16(off + 2, CLASS_IN);
  off += 4;
  // OPT: root owner, TYPE 41, CLASS = UDP size, TTL = ext-rcode | version | DO | Z, RDLEN 0.
  out[off] = 0;
  v.setUint16(off + 1, TYPE.OPT);
  v.setUint16(off + 3, EDNS_UDP_SIZE);
  v.setUint32(off + 5, dnssecOk ? 0x8000 : 0);
  v.setUint16(off + 9, 0);
  return out;
}

// ---------------------------------------------------------------------------
// Parsed message shapes
// ---------------------------------------------------------------------------

export interface Header {
  id: number;
  /** True for a response. */
  qr: boolean;
  opcode: number;
  aa: boolean;
  /** Truncated. */
  tc: boolean;
  rd: boolean;
  ra: boolean;
  /** The resolver says it validated the answer. BIP 353 forbids trusting this. */
  ad: boolean;
  cd: boolean;
  /** The 4-bit RCODE from the header; see `Message.rcode` for the extended code. */
  rcode: number;
  qdcount: number;
  ancount: number;
  nscount: number;
  arcount: number;
}

export interface Question {
  name: string;
  type: number;
  typeName: string;
  class: number;
}

export interface TxtString {
  /** Raw bytes of this piece (at most 255). */
  bytes: Uint8Array;
  /** Byte length, as stored in DNS. */
  length: number;
  /** UTF-8 decoded; invalid bytes become U+FFFD. */
  text: string;
  /** False when the bytes are not valid UTF-8. */
  utf8: boolean;
}

export interface EdnsOption {
  code: number;
  data: Uint8Array;
}

export interface ExtendedError {
  infoCode: number;
  /** IANA name, for example "DNSSEC Bogus". */
  infoName: string;
  /** Free text from the resolver; may be empty. */
  text: string;
}

export type RData =
  | { type: 'A'; address: string }
  | { type: 'AAAA'; address: string }
  | { type: 'NS'; target: string }
  | { type: 'CNAME'; target: string }
  | { type: 'DNAME'; target: string }
  | {
      type: 'SOA';
      mname: string;
      rname: string;
      serial: number;
      refresh: number;
      retry: number;
      expire: number;
      minimum: number;
    }
  | {
      type: 'TXT';
      strings: TxtString[];
      /** All pieces joined, as bytes and as UTF-8 text. */
      joined: Uint8Array;
      text: string;
    }
  | { type: 'DS'; keyTag: number; algorithm: number; digestType: number; digest: Uint8Array }
  | {
      type: 'DNSKEY';
      flags: number;
      protocol: number;
      algorithm: number;
      publicKey: Uint8Array;
      /** Flag bit 7: a zone key, usable for zone signatures. */
      zoneKey: boolean;
      /** Flag bit 15: secure entry point (usually the KSK the DS points at). */
      sep: boolean;
      /** Flag bit 8: revoked (RFC 5011). */
      revoked: boolean;
    }
  | {
      type: 'RRSIG';
      typeCovered: number;
      typeCoveredName: string;
      algorithm: number;
      labels: number;
      originalTtl: number;
      /** Serial-number times (RFC 4034 §3.1.5); see `serialToUnix` in dnssec-util. */
      expiration: number;
      inception: number;
      keyTag: number;
      signerName: string;
      signature: Uint8Array;
    }
  | { type: 'NSEC'; nextName: string; types: number[] }
  | {
      type: 'NSEC3';
      hashAlgorithm: number;
      flags: number;
      optOut: boolean;
      iterations: number;
      salt: Uint8Array;
      nextHashed: Uint8Array;
      /** `nextHashed` in base32hex (RFC 4648), lowercase, as owner names use it. */
      nextHashedBase32: string;
      types: number[];
    }
  | {
      type: 'NSEC3PARAM';
      hashAlgorithm: number;
      flags: number;
      iterations: number;
      salt: Uint8Array;
    }
  | {
      type: 'OPT';
      udpSize: number;
      /** Upper 8 bits of the 12-bit RCODE. */
      extendedRcode: number;
      version: number;
      dnssecOk: boolean;
      /** The 16 EDNS flag bits (DO is 0x8000). */
      flags: number;
      options: EdnsOption[];
      extendedErrors: ExtendedError[];
    }
  | { type: 'unknown' };

export interface ResourceRecord {
  name: string;
  type: number;
  typeName: string;
  class: number;
  ttl: number;
  /**
   * Record data as wire bytes. For types with embedded names (NS, CNAME, DNAME, SOA,
   * RRSIG, NSEC) compression pointers are expanded, so the bytes stand on their own.
   * Unknown types are kept exactly as received.
   */
  rdata: Uint8Array;
  data: RData;
}

export interface Edns {
  udpSize: number;
  version: number;
  dnssecOk: boolean;
  flags: number;
  options: EdnsOption[];
  extendedErrors: ExtendedError[];
}

export interface Message {
  header: Header;
  /** Full response code, including the EDNS extended bits. */
  rcode: number;
  rcodeName: string;
  questions: Question[];
  answers: ResourceRecord[];
  authority: ResourceRecord[];
  /** Additional records, without the OPT record (that is in `edns`). */
  additional: ResourceRecord[];
  edns?: Edns;
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/** Most compression pointers one name may follow. Pointers only go backwards, so this is a backstop. */
const MAX_POINTERS = 128;
const MAX_MESSAGE = 65535;

class Reader {
  off = 0;
  constructor(
    readonly buf: Uint8Array,
    readonly view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  ) {}

  need(n: number, what: string): void {
    if (this.off + n > this.buf.length) fail(`The DNS message ends in the middle of ${what}.`);
  }
  u8(what: string): number {
    this.need(1, what);
    return this.buf[this.off++]!;
  }
  u16(what: string): number {
    this.need(2, what);
    const v = this.view.getUint16(this.off);
    this.off += 2;
    return v;
  }
  u32(what: string): number {
    this.need(4, what);
    const v = this.view.getUint32(this.off);
    this.off += 4;
    return v;
  }
  bytes(n: number, what: string): Uint8Array {
    this.need(n, what);
    const out = this.buf.slice(this.off, this.off + n);
    this.off += n;
    return out;
  }
}

/**
 * Reads a possibly compressed name starting at `start`. Returns the labels and the
 * offset just past the name in its original position. Each pointer must land before the
 * start of the stretch it was found in, so a loop is impossible; the pointer count and
 * 255-byte limit are enforced too.
 */
function readName(buf: Uint8Array, start: number, end = buf.length): [Uint8Array[], number] {
  const labels: Uint8Array[] = [];
  let off = start;
  let after = -1;
  let total = 1;
  let pointers = 0;
  let limit = end; // the first stretch is bounded by the rdata end; pointer targets by the message
  let stretch = start;
  for (;;) {
    if (off >= limit) fail('A DNS name runs past the end of its data.');
    const len = buf[off]!;
    if (len === 0) {
      if (after < 0) after = off + 1;
      break;
    }
    const kind = len & 0xc0;
    if (kind === 0xc0) {
      if (off + 1 >= limit) fail('A DNS name pointer is cut off.');
      const target = ((len & 0x3f) << 8) | buf[off + 1]!;
      if (after < 0) after = off + 2;
      if (++pointers > MAX_POINTERS) fail('A DNS name has too many compression pointers.');
      // Each jump lands before where the current stretch began, so offsets strictly
      // decrease and a loop is impossible.
      if (target >= stretch) fail('A DNS name pointer does not point to an earlier name.');
      off = target;
      stretch = target;
      limit = buf.length;
      continue;
    }
    if (kind !== 0) fail('A DNS name uses an unsupported label type.');
    if (off + 1 + len > limit) fail('A DNS label runs past the end of its data.');
    total += len + 1;
    if (total > MAX_NAME) fail('A DNS name is longer than 255 bytes.');
    labels.push(buf.slice(off + 1, off + 1 + len));
    off += 1 + len;
  }
  return [labels, after];
}

const textDecoder = new TextDecoder('utf-8');
const strictDecoder = new TextDecoder('utf-8', { fatal: true });

function decodeText(bytes: Uint8Array): { text: string; utf8: boolean } {
  try {
    return { text: strictDecoder.decode(bytes), utf8: true };
  } catch {
    return { text: textDecoder.decode(bytes), utf8: false };
  }
}

function formatIPv4(b: Uint8Array): string {
  return Array.from(b).join('.');
}

/** RFC 5952 form: lowercase, leading zeros dropped, longest run of 2+ zero groups as `::`. */
export function formatIPv6(b: Uint8Array): string {
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((b[i]! << 8) | b[i + 1]!);
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart < 0) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

const BASE32HEX = '0123456789abcdefghijklmnopqrstuv';

/** Base32hex without padding (RFC 4648 §7), lowercase, as NSEC3 owner names use it. */
export function toBase32Hex(bytes: Uint8Array): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32HEX[(acc >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += BASE32HEX[(acc << (5 - bits)) & 31]!;
  return out;
}

/** Type bitmap (RFC 4034 §4.1.2): window blocks in ascending order, 1–32 bytes each. */
function readTypeBitmap(buf: Uint8Array, start: number, end: number): number[] {
  const types: number[] = [];
  let off = start;
  let lastWindow = -1;
  while (off < end) {
    if (off + 2 > end) fail('An NSEC type bitmap is cut off.');
    const window = buf[off]!;
    const len = buf[off + 1]!;
    off += 2;
    if (window <= lastWindow) fail('An NSEC type bitmap has windows out of order.');
    if (len < 1 || len > 32) fail('An NSEC type bitmap window has a bad length.');
    if (off + len > end) fail('An NSEC type bitmap window runs past its data.');
    for (let i = 0; i < len; i++) {
      const byte = buf[off + i]!;
      for (let bit = 0; bit < 8; bit++) {
        if (byte & (0x80 >> bit)) types.push(window * 256 + i * 8 + bit);
      }
    }
    lastWindow = window;
    off += len;
  }
  return types;
}

function exact(len: number, want: number, what: string): void {
  if (len !== want) fail(`A ${what} record has ${len} bytes of data, not ${want}.`);
}

function atLeast(len: number, want: number, what: string): void {
  if (len < want) fail(`A ${what} record is too short.`);
}

interface ParsedRdata {
  data: RData;
  /** Self-contained rdata (names decompressed) when it differs from the raw bytes. */
  rdata: Uint8Array;
}

function parseEdns(rdata: Uint8Array): { options: EdnsOption[]; extendedErrors: ExtendedError[] } {
  const options: EdnsOption[] = [];
  const extendedErrors: ExtendedError[] = [];
  const view = new DataView(rdata.buffer, rdata.byteOffset, rdata.byteLength);
  let off = 0;
  while (off < rdata.length) {
    if (off + 4 > rdata.length) fail('An EDNS option header is cut off.');
    const code = view.getUint16(off);
    const len = view.getUint16(off + 2);
    off += 4;
    if (off + len > rdata.length) fail('An EDNS option runs past the OPT record.');
    const data = rdata.slice(off, off + len);
    off += len;
    options.push({ code, data });
    if (code === EDNS_OPTION.EDE) {
      if (data.length < 2) fail('An Extended DNS Error option is too short.');
      const infoCode = (data[0]! << 8) | data[1]!;
      // RFC 8914 §2: the text is UTF-8 and SHOULD NOT be NUL-terminated; drop one if present.
      let textBytes = data.subarray(2);
      if (textBytes.length > 0 && textBytes[textBytes.length - 1] === 0) {
        textBytes = textBytes.subarray(0, -1);
      }
      extendedErrors.push({
        infoCode,
        infoName: edeName(infoCode),
        text: textDecoder.decode(textBytes)
      });
    }
  }
  return { options, extendedErrors };
}

function parseRdata(
  buf: Uint8Array,
  type: number,
  start: number,
  len: number,
  klass: number,
  ttl: number
): ParsedRdata {
  const end = start + len;
  const raw = buf.slice(start, end);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const name = (off: number): [string, Uint8Array, number] => {
    const [labels, next] = readName(buf, off, end);
    return [formatName(labels), labelsToWire(labels, false), next];
  };
  const done = (next: number, what: string): void => {
    if (next !== end) fail(`A ${what} record has extra bytes after its data.`);
  };

  switch (type) {
    case TYPE.A:
      exact(len, 4, 'A');
      return { data: { type: 'A', address: formatIPv4(raw) }, rdata: raw };
    case TYPE.AAAA:
      exact(len, 16, 'AAAA');
      return { data: { type: 'AAAA', address: formatIPv6(raw) }, rdata: raw };
    case TYPE.NS:
    case TYPE.CNAME:
    case TYPE.DNAME: {
      const what = typeName(type) as 'NS' | 'CNAME' | 'DNAME';
      const [target, wire, next] = name(start);
      done(next, what);
      return { data: { type: what, target }, rdata: wire };
    }
    case TYPE.SOA: {
      const [mname, mwire, n1] = name(start);
      const [rname, rwire, n2] = name(n1);
      if (end - n2 !== 20) fail('A SOA record has the wrong length.');
      const fixed = buf.slice(n2, end);
      const rdata = new Uint8Array(mwire.length + rwire.length + 20);
      rdata.set(mwire, 0);
      rdata.set(rwire, mwire.length);
      rdata.set(fixed, mwire.length + rwire.length);
      return {
        data: {
          type: 'SOA',
          mname,
          rname,
          serial: view.getUint32(n2),
          refresh: view.getUint32(n2 + 4),
          retry: view.getUint32(n2 + 8),
          expire: view.getUint32(n2 + 12),
          minimum: view.getUint32(n2 + 16)
        },
        rdata
      };
    }
    case TYPE.TXT: {
      // RFC 1035 §3.3.14: one or more <character-string>s.
      if (len === 0) fail('A TXT record has no text strings.');
      const strings: TxtString[] = [];
      let off = start;
      while (off < end) {
        const n = buf[off]!;
        if (off + 1 + n > end) fail('A TXT string runs past the end of its record.');
        const bytes = buf.slice(off + 1, off + 1 + n);
        strings.push({ bytes, length: n, ...decodeText(bytes) });
        off += 1 + n;
      }
      const joined = new Uint8Array(strings.reduce((s, p) => s + p.length, 0));
      let o = 0;
      for (const s of strings) {
        joined.set(s.bytes, o);
        o += s.length;
      }
      return {
        data: { type: 'TXT', strings, joined, text: decodeText(joined).text },
        rdata: raw
      };
    }
    case TYPE.DS: {
      atLeast(len, 5, 'DS');
      const data: RData = {
        type: 'DS',
        keyTag: view.getUint16(start),
        algorithm: buf[start + 2]!,
        digestType: buf[start + 3]!,
        digest: buf.slice(start + 4, end)
      };
      return { data, rdata: raw };
    }
    case TYPE.DNSKEY: {
      atLeast(len, 5, 'DNSKEY');
      const flags = view.getUint16(start);
      const data: RData = {
        type: 'DNSKEY',
        flags,
        protocol: buf[start + 2]!,
        algorithm: buf[start + 3]!,
        publicKey: buf.slice(start + 4, end),
        zoneKey: (flags & 0x0100) !== 0,
        sep: (flags & 0x0001) !== 0,
        revoked: (flags & 0x0080) !== 0
      };
      return { data, rdata: raw };
    }
    case TYPE.RRSIG: {
      atLeast(len, 19, 'RRSIG');
      const typeCovered = view.getUint16(start);
      const [signerName, swire, next] = name(start + 18);
      const signature = buf.slice(next, end);
      if (signature.length === 0) fail('An RRSIG record has no signature.');
      const rdata = new Uint8Array(18 + swire.length + signature.length);
      rdata.set(buf.subarray(start, start + 18), 0);
      rdata.set(swire, 18);
      rdata.set(signature, 18 + swire.length);
      return {
        data: {
          type: 'RRSIG',
          typeCovered,
          typeCoveredName: typeName(typeCovered),
          algorithm: buf[start + 2]!,
          labels: buf[start + 3]!,
          originalTtl: view.getUint32(start + 4),
          expiration: view.getUint32(start + 8),
          inception: view.getUint32(start + 12),
          keyTag: view.getUint16(start + 16),
          signerName,
          signature
        },
        rdata
      };
    }
    case TYPE.NSEC: {
      const [nextName, nwire, next] = name(start);
      const types = readTypeBitmap(buf, next, end);
      const bitmap = buf.slice(next, end);
      const rdata = new Uint8Array(nwire.length + bitmap.length);
      rdata.set(nwire, 0);
      rdata.set(bitmap, nwire.length);
      return { data: { type: 'NSEC', nextName, types }, rdata };
    }
    case TYPE.NSEC3: {
      atLeast(len, 6, 'NSEC3');
      const saltLen = buf[start + 4]!;
      let off = start + 5;
      if (off + saltLen + 1 > end) fail('An NSEC3 salt runs past its record.');
      const salt = buf.slice(off, off + saltLen);
      off += saltLen;
      const hashLen = buf[off]!;
      off += 1;
      if (hashLen === 0 || off + hashLen > end) fail('An NSEC3 next hash runs past its record.');
      const nextHashed = buf.slice(off, off + hashLen);
      off += hashLen;
      const flags = buf[start + 1]!;
      return {
        data: {
          type: 'NSEC3',
          hashAlgorithm: buf[start]!,
          flags,
          optOut: (flags & 1) !== 0,
          iterations: view.getUint16(start + 2),
          salt,
          nextHashed,
          nextHashedBase32: toBase32Hex(nextHashed),
          types: readTypeBitmap(buf, off, end)
        },
        rdata: raw
      };
    }
    case TYPE.NSEC3PARAM: {
      atLeast(len, 5, 'NSEC3PARAM');
      const saltLen = buf[start + 4]!;
      if (start + 5 + saltLen !== end) fail('An NSEC3PARAM record has the wrong length.');
      return {
        data: {
          type: 'NSEC3PARAM',
          hashAlgorithm: buf[start]!,
          flags: buf[start + 1]!,
          iterations: view.getUint16(start + 2),
          salt: buf.slice(start + 5, end)
        },
        rdata: raw
      };
    }
    case TYPE.OPT: {
      const { options, extendedErrors } = parseEdns(raw);
      const flags = ttl & 0xffff;
      return {
        data: {
          type: 'OPT',
          udpSize: klass,
          extendedRcode: ttl >>> 24,
          version: (ttl >>> 16) & 0xff,
          dnssecOk: (flags & 0x8000) !== 0,
          flags,
          options,
          extendedErrors
        },
        rdata: raw
      };
    }
    default:
      return { data: { type: 'unknown' }, rdata: raw };
  }
}

function readRecord(r: Reader): ResourceRecord {
  const [labels, next] = readName(r.buf, r.off);
  r.off = next;
  const type = r.u16('a record type');
  const klass = r.u16('a record class');
  const ttl = r.u32('a record TTL');
  const len = r.u16('a record length');
  r.need(len, 'record data');
  const start = r.off;
  r.off += len;
  const { data, rdata } = parseRdata(r.buf, type, start, len, klass, ttl);
  return {
    name: formatName(labels),
    type,
    typeName: typeName(type),
    class: klass,
    ttl,
    rdata,
    data
  };
}

/**
 * Parses a DNS message. Throws a DecodeError when the message is malformed; unknown
 * record types are kept with their raw data. Bytes after the last section are ignored.
 */
export function parseMessage(bytes: Uint8Array): Message {
  if (bytes.length > MAX_MESSAGE) fail('The DNS message is larger than 65535 bytes.');
  if (bytes.length < 12) fail('The DNS message is shorter than its 12-byte header.');
  const r = new Reader(bytes);
  const id = r.u16('the header');
  const f1 = r.u8('the header');
  const f2 = r.u8('the header');
  const header: Header = {
    id,
    qr: (f1 & 0x80) !== 0,
    opcode: (f1 >> 3) & 0x0f,
    aa: (f1 & 0x04) !== 0,
    tc: (f1 & 0x02) !== 0,
    rd: (f1 & 0x01) !== 0,
    ra: (f2 & 0x80) !== 0,
    ad: (f2 & 0x20) !== 0,
    cd: (f2 & 0x10) !== 0,
    rcode: f2 & 0x0f,
    qdcount: r.u16('the header'),
    ancount: r.u16('the header'),
    nscount: r.u16('the header'),
    arcount: r.u16('the header')
  };

  // Each loop below consumes at least one byte per item or throws, so a lying count
  // can't run longer than the message itself.
  const questions: Question[] = [];
  for (let i = 0; i < header.qdcount; i++) {
    const [labels, next] = readName(bytes, r.off);
    r.off = next;
    const type = r.u16('a question');
    const klass = r.u16('a question');
    questions.push({ name: formatName(labels), type, typeName: typeName(type), class: klass });
  }
  const section = (count: number): ResourceRecord[] => {
    const out: ResourceRecord[] = [];
    for (let i = 0; i < count; i++) out.push(readRecord(r));
    return out;
  };
  const answers = section(header.ancount);
  const authority = section(header.nscount);
  const allAdditional = section(header.arcount);

  let edns: Edns | undefined;
  let extendedRcode = 0;
  const additional: ResourceRecord[] = [];
  for (const rr of allAdditional) {
    if (rr.data.type !== 'OPT') {
      additional.push(rr);
      continue;
    }
    if (edns) fail('The DNS message has more than one OPT record.');
    if (rr.name !== '.') fail('The OPT record is not owned by the root.');
    extendedRcode = rr.data.extendedRcode;
    edns = {
      udpSize: rr.data.udpSize,
      version: rr.data.version,
      dnssecOk: rr.data.dnssecOk,
      flags: rr.data.flags,
      options: rr.data.options,
      extendedErrors: rr.data.extendedErrors
    };
  }
  for (const rr of [...answers, ...authority]) {
    if (rr.type === TYPE.OPT) fail('An OPT record appears outside the additional section.');
  }

  const rcode = (extendedRcode << 4) | header.rcode;
  const message: Message = {
    header,
    rcode,
    rcodeName: rcodeName(rcode),
    questions,
    answers,
    authority,
    additional
  };
  if (edns) message.edns = edns;
  return message;
}

// ---------------------------------------------------------------------------
// Canonical record data (RFC 4034 §6.2, as corrected by RFC 6840 §5.1)
// ---------------------------------------------------------------------------

/**
 * The record's data in canonical form, as signed: names in NS, CNAME, DNAME, SOA and
 * the RRSIG signer lowercased. NSEC's next name keeps its case (RFC 6840 §5.1).
 */
export function canonicalRdata(rr: ResourceRecord): Uint8Array {
  const d = rr.data;
  switch (d.type) {
    case 'NS':
    case 'CNAME':
    case 'DNAME':
      return nameToWire(d.target, { canonical: true });
    case 'SOA': {
      const m = nameToWire(d.mname, { canonical: true });
      const r = nameToWire(d.rname, { canonical: true });
      const out = new Uint8Array(m.length + r.length + 20);
      out.set(m, 0);
      out.set(r, m.length);
      out.set(rr.rdata.subarray(rr.rdata.length - 20), m.length + r.length);
      return out;
    }
    case 'RRSIG': {
      const s = nameToWire(d.signerName, { canonical: true });
      const out = new Uint8Array(18 + s.length + d.signature.length);
      out.set(rr.rdata.subarray(0, 18), 0);
      out.set(s, 18);
      out.set(d.signature, 18 + s.length);
      return out;
    }
    default:
      return rr.rdata;
  }
}
