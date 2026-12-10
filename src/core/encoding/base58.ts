/** Base58 and base58check (Bitcoin alphabet, double-SHA256 checksum). */
import { sha256 } from '@noble/hashes/sha2.js';
import { fail } from '../errors.js';
import { concat, equal } from './bytes.js';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const REVERSE: Record<string, number> = Object.fromEntries(
  [...ALPHABET].map((c, i) => [c, i] as const)
);

/** Encodes bytes as base58; each leading zero byte becomes a leading "1". */
export function encodeBase58(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  // Little-endian base-58 digits of the number formed by the remaining bytes.
  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i]!;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '1'.repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += ALPHABET[digits[i]!];
  return out;
}

/** Decodes base58 to bytes; each leading "1" becomes a leading zero byte. */
export function decodeBase58(str: string): Uint8Array {
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;
  // Little-endian bytes of the number formed by the remaining characters.
  const bytes: number[] = [];
  for (let i = zeros; i < str.length; i++) {
    const ch = str[i]!;
    const v = REVERSE[ch];
    if (v === undefined) fail(`Contains "${ch}", which base58 does not use.`);
    let carry = v;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j]! * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[out.length - 1 - i] = bytes[i]!;
  return out;
}

function checksum(payload: Uint8Array): Uint8Array {
  return sha256(sha256(payload)).subarray(0, 4);
}

/** Encodes bytes as base58check (payload followed by 4 checksum bytes). */
export function encodeBase58Check(payload: Uint8Array): string {
  return encodeBase58(concat(payload, checksum(payload)));
}

/** Decodes base58check and returns the payload without its checksum. */
export function decodeBase58Check(str: string): Uint8Array {
  const raw = decodeBase58(str);
  if (raw.length < 4) fail('Too short to hold a base58check checksum.');
  const payload = raw.subarray(0, -4);
  if (!equal(raw.subarray(-4), checksum(payload))) {
    fail('Checksum does not match; the string has a typo or was cut off.');
  }
  return payload;
}
