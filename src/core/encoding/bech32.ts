/**
 * bech32 (BIP 173) and bech32m (BIP 350), plus the checksum-less form BOLT12 uses.
 * Works on 5-bit words; `convertBits` moves between words and bytes.
 */
import { fail } from '../errors.js';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const REVERSE: Record<string, number> = Object.fromEntries(
  [...CHARSET].map((c, i) => [c, i] as const)
);
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

export type Variant = 'bech32' | 'bech32m';
const CONST: Record<Variant, number> = { bech32: 1, bech32m: 0x2bc830a3 };

function polymod(values: readonly number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i]!;
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

export interface Bech32 {
  hrp: string;
  /** Data words, without the checksum. */
  words: number[];
  variant: Variant;
}

/** Lower-cases the string, rejecting mixed case and characters outside printable ASCII. */
function normalise(str: string): string {
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code < 33 || code > 126) fail('Contains a character that is not printable ASCII.');
  }
  const lower = str.toLowerCase();
  if (str !== lower && str !== str.toUpperCase()) fail('Mixes upper and lower case.');
  return lower;
}

function splitWords(lower: string, minData: number): { hrp: string; words: number[] } {
  const pos = lower.lastIndexOf('1');
  if (pos < 1) fail('Missing the "1" separator after the prefix.');
  if (lower.length - pos - 1 < minData) fail('Too short.');
  const hrp = lower.slice(0, pos);
  const words: number[] = [];
  for (const ch of lower.slice(pos + 1)) {
    const v = REVERSE[ch];
    if (v === undefined) fail(`Contains "${ch}", which bech32 does not use.`);
    words.push(v);
  }
  return { hrp, words };
}

/**
 * Decodes a checksummed bech32 or bech32m string.
 * @param limit maximum total length (90 per BIP 173; Lightning invoices need more).
 */
export function decode(str: string, limit: number | false = 90): Bech32 {
  if (limit !== false && str.length > limit) fail(`Longer than ${limit} characters.`);
  const { hrp, words } = splitWords(normalise(str), 6);
  const check = polymod([...hrpExpand(hrp), ...words]);
  let variant: Variant;
  if (check === CONST.bech32) variant = 'bech32';
  else if (check === CONST.bech32m) variant = 'bech32m';
  else fail('Checksum does not match; the string has a typo or was cut off.');
  return { hrp, words: words.slice(0, -6), variant };
}

export function encode(hrp: string, words: readonly number[], variant: Variant): string {
  const values = [...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const mod = polymod(values) ^ CONST[variant];
  let out = hrp + '1';
  for (const w of words) out += CHARSET[w];
  for (let i = 0; i < 6; i++) out += CHARSET[(mod >>> (5 * (5 - i))) & 31];
  return out;
}

/**
 * Decodes the checksum-less bech32 BOLT12 uses. A `+` followed by optional
 * whitespace joins parts of a long string and is removed first.
 */
export function decodeNoChecksum(str: string): { hrp: string; words: number[] } {
  if (/^\+|\+\s*$/.test(str.trim())) fail('Starts or ends with "+".');
  if (/\+\s*\+/.test(str)) fail('Has two "+" joins in a row.');
  const joined = str.trim().replace(/\+\s*/g, '');
  if (/\s/.test(joined)) fail('Contains whitespace that is not part of a "+" join.');
  return splitWords(normalise(joined), 1);
}

/**
 * Regroups bits, e.g. 8-bit bytes to 5-bit words (`pad` true) or back (`pad` false).
 * Without padding, leftover bits must be fewer than `from` and all zero.
 */
export function convertBits(
  data: readonly number[] | Uint8Array,
  from: number,
  to: number,
  pad: boolean
): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const max = (1 << to) - 1;
  for (const v of data) {
    if (v < 0 || v >> from !== 0) fail('Value out of range while regrouping bits.');
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & max);
    }
    acc &= (1 << bits) - 1;
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & max);
  } else if (bits >= from || ((acc << (to - bits)) & max) !== 0) {
    fail('Has leftover padding bits that are not zero.');
  }
  return out;
}

export function wordsToBytes(words: readonly number[]): Uint8Array {
  return Uint8Array.from(convertBits(words, 5, 8, false));
}

export function bytesToWords(bytes: Uint8Array): number[] {
  return convertBits(bytes, 8, 5, true);
}
