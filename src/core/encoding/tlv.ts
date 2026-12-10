/**
 * BOLT #1 BigSize integers, TLV streams and the fundamental types used inside them.
 * https://github.com/lightning/bolts/blob/master/01-messaging.md#type-length-value-format
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { fail } from '../errors.js';

const U64_MAX = (1n << 64n) - 1n;

/**
 * Reads a BigSize integer at `offset`. Rejects encodings that are cut off or
 * longer than needed. `what` names the number in error messages.
 */
export function readBigSize(
  bytes: Uint8Array,
  offset = 0,
  what = 'a number'
): { value: bigint; next: number } {
  const first = bytes[offset];
  if (first === undefined) fail(`The data ends before ${what}.`);
  if (first < 0xfd) return { value: BigInt(first), next: offset + 1 };

  const size = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  const min = first === 0xfd ? 0xfdn : first === 0xfe ? 0x10000n : 0x100000000n;
  if (offset + 1 + size > bytes.length) fail(`The data ends partway through ${what}.`);
  let value = 0n;
  for (let i = 1; i <= size; i++) value = (value << 8n) | BigInt(bytes[offset + i]!);
  if (value < min) fail(`${capitalise(what)} is not minimally encoded.`);
  return { value, next: offset + 1 + size };
}

/** Encodes a BigSize integer (0 to 2^64 - 1). */
export function encodeBigSize(value: bigint): Uint8Array {
  if (value < 0n || value > U64_MAX) fail('A BigSize number must be between 0 and 2^64 - 1.');
  if (value < 0xfdn) return Uint8Array.of(Number(value));
  const [prefix, size] =
    value < 0x10000n ? [0xfd, 2] : value < 0x100000000n ? [0xfe, 4] : [0xff, 8];
  const out = new Uint8Array(1 + size);
  out[0] = prefix;
  for (let i = size; i >= 1; i--) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
}

export interface TlvRecord {
  type: bigint;
  value: Uint8Array;
}

export interface TlvStream {
  /** Every record, in stream order (strictly increasing type). */
  records: TlvRecord[];
  /** Unknown even types: BOLT #1 says the whole stream must be rejected. */
  unknownEven: bigint[];
  /** Unknown odd types: BOLT #1 says to skip them. */
  unknownOdd: bigint[];
}

/**
 * Splits a TLV stream into records. Throws a DecodeError when a type or
 * length is cut off or not minimal, a value is longer than the bytes left, or
 * types are not strictly increasing. Unknown types (per `isKnown`) do not
 * throw; they are listed as even (required) or odd (optional) for the caller.
 */
export function parseTlvStream(
  bytes: Uint8Array,
  isKnown: (type: bigint) => boolean = () => false
): TlvStream {
  const records: TlvRecord[] = [];
  const unknownEven: bigint[] = [];
  const unknownOdd: bigint[] = [];
  let offset = 0;
  let previous: bigint | undefined;

  while (offset < bytes.length) {
    const t = readBigSize(bytes, offset, 'a TLV type');
    const type = t.value;
    const l = readBigSize(bytes, t.next, `the length of TLV type ${type}`);
    const remaining = bytes.length - l.next;
    if (l.value > BigInt(remaining)) {
      fail(`TLV type ${type} says it holds ${l.value} bytes, but only ${remaining} are left.`);
    }
    if (previous !== undefined && type <= previous) {
      fail(
        type === previous
          ? `TLV type ${type} appears twice.`
          : `TLV type ${type} comes after type ${previous}; types must be in increasing order.`
      );
    }
    const end = l.next + Number(l.value);
    records.push({ type, value: bytes.slice(l.next, end) });
    if (!isKnown(type)) (type % 2n === 0n ? unknownEven : unknownOdd).push(type);
    previous = type;
    offset = end;
  }
  return { records, unknownEven, unknownOdd };
}

function readTruncated(value: Uint8Array, maxBytes: number, what: string): bigint {
  if (value.length > maxBytes) {
    fail(`${capitalise(what)} is ${value.length} bytes long; the most allowed is ${maxBytes}.`);
  }
  if (value[0] === 0) fail(`${capitalise(what)} is not minimally encoded (it has a leading zero).`);
  let n = 0n;
  for (const b of value) n = (n << 8n) | BigInt(b);
  return n;
}

/** Truncated u64 (`tu64`): 0 to 8 bytes, big-endian, no leading zero bytes. */
export function readTu64(value: Uint8Array, what = 'a tu64 integer'): bigint {
  return readTruncated(value, 8, what);
}

/** Truncated u32 (`tu32`): 0 to 4 bytes, big-endian, no leading zero bytes. */
export function readTu32(value: Uint8Array, what = 'a tu32 integer'): number {
  return Number(readTruncated(value, 4, what));
}

/** Truncated u16 (`tu16`): 0 to 2 bytes, big-endian, no leading zero bytes. */
export function readTu16(value: Uint8Array, what = 'a tu16 integer'): number {
  return Number(readTruncated(value, 2, what));
}

/** True for a 33-byte compressed secp256k1 public key that lies on the curve. */
export function isValidPoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) return false;
  return secp256k1.utils.isValidPublicKey(bytes, true);
}

/**
 * Reads fixed-size fields from a byte string in order. Each read names the
 * field so a short input fails with a message that says what was cut off.
 */
export class ByteReader {
  private offset = 0;

  /** `context` names the whole value, e.g. "offer_paths". */
  constructor(
    private readonly bytes: Uint8Array,
    private readonly context: string
  ) {}

  get remaining(): number {
    return this.bytes.length - this.offset;
  }

  peek(): number | undefined {
    return this.bytes[this.offset];
  }

  bytesOf(n: number, what: string): Uint8Array {
    if (n > this.remaining) fail(`The ${this.context} value ends partway through ${what}.`);
    const out = this.bytes.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  u8(what: string): number {
    return this.bytesOf(1, what)[0]!;
  }

  u16(what: string): number {
    const b = this.bytesOf(2, what);
    return (b[0]! << 8) | b[1]!;
  }

  u64(what: string): bigint {
    let n = 0n;
    for (const b of this.bytesOf(8, what)) n = (n << 8n) | BigInt(b);
    return n;
  }

  /** A 33-byte compressed public key; throws if it is not a valid secp256k1 point. */
  point(what: string): Uint8Array {
    const p = this.bytesOf(33, what);
    if (!isValidPoint(p)) fail(`In ${this.context}, ${what} is not a valid public key.`);
    return p;
  }
}

function capitalise(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}
