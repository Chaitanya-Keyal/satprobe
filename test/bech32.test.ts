import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { DecodeError } from '../src/core/errors.js';
import {
  bytesToWords,
  convertBits,
  decode,
  encode,
  wordsToBytes
} from '../src/core/encoding/bech32.js';

/*
 * Official vectors, read straight from the BIP texts (data only, parsed below):
 * https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0173.mediawiki
 *   sha256 b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543
 * https://github.com/bitcoin/bips/blob/8d36efb3e056bce8ad90fa2e792645ac764e979e/bip-0350.mediawiki
 *   sha256 94b0018abd4e674ee8ef4d13844394e43cd5803fc28895b3e5f7317fca376b3b
 */
const read = (name: string) => readFileSync(new URL(`vectors/${name}`, import.meta.url), 'utf8');
const bip173 = read('bip-0173.mediawiki');
const bip350 = read('bip-0350.mediawiki');

/**
 * The `* <tt>…</tt>` list items after `heading`, up to the next "The following"
 * line or section. Items written as `0x20 + <tt>…</tt>` or `<tt>…</tt> + 0xFF`
 * get that byte as a character.
 */
function items(text: string, heading: string): string[] {
  const start = text.indexOf(heading);
  if (start === -1) throw new Error(`heading not found: ${heading}`);
  const out: string[] = [];
  const lines = text
    .slice(start + heading.length)
    .split('\n')
    .slice(1);
  for (const line of lines) {
    if (line.startsWith('The following') || line.startsWith('==')) break;
    const m = /^\* (?:0x([0-9A-F]{2}) \+ )?<tt>(.*?)<\/tt>(?: \+ 0x([0-9A-F]{2}))?/.exec(line);
    if (!m) continue;
    const byte = (h: string | undefined) => (h ? String.fromCharCode(parseInt(h, 16)) : '');
    out.push(byte(m[1]) + m[2]! + byte(m[3]));
  }
  return out;
}

const cases = {
  bech32Valid: items(bip173, 'The following strings are valid Bech32:'),
  bech32Invalid: items(bip173, 'The following string are not valid Bech32 '),
  bech32mValid: items(bip350, 'The following strings are valid Bech32m:'),
  bech32mInvalid: items(bip350, 'The following string are not valid Bech32m ')
};

test('the vector lists parse to the expected sizes', () => {
  expect(cases.bech32Valid).toHaveLength(7);
  expect(cases.bech32Invalid).toHaveLength(12);
  expect(cases.bech32mValid).toHaveLength(7);
  expect(cases.bech32mInvalid).toHaveLength(14);
  expect(cases.bech32Invalid[0]).toBe(' 1nwldj5');
  expect(cases.bech32Invalid[8]).toBe('de1lg7wt\xff');
});

describe('BIP 173 bech32', () => {
  test.each(cases.bech32Valid)('valid: %s', (s) => {
    const d = decode(s);
    expect(d.variant).toBe('bech32');
    expect(encode(d.hrp, d.words, 'bech32')).toBe(s.toLowerCase());
  });

  test.each(cases.bech32Invalid)('invalid: %p', (s) => {
    expect(() => decode(s)).toThrow(DecodeError);
  });
});

describe('BIP 350 bech32m', () => {
  test.each(cases.bech32mValid)('valid: %s', (s) => {
    const d = decode(s);
    expect(d.variant).toBe('bech32m');
    expect(encode(d.hrp, d.words, 'bech32m')).toBe(s.toLowerCase());
  });

  test.each(cases.bech32mInvalid)('invalid: %p', (s) => {
    expect(() => decode(s)).toThrow(DecodeError);
  });
});

describe('error messages', () => {
  test('one changed character fails the checksum', () => {
    expect(() => decode('a12uel5m')).toThrow('Checksum does not match');
  });

  test('mixed case', () => {
    expect(() => decode('A12uel5l')).toThrow('Mixes upper and lower case.');
  });

  test('length limit can be lifted', () => {
    const long = encode('lnurl', new Array(100).fill(0), 'bech32');
    expect(() => decode(long)).toThrow('Longer than 90 characters.');
    expect(decode(long, false).words).toHaveLength(100);
  });
});

describe('convertBits', () => {
  test('bytes round-trip through words', () => {
    const bytes = Uint8Array.from([0, 1, 2, 254, 255]);
    expect(wordsToBytes(bytesToWords(bytes))).toEqual(bytes);
  });

  test('rejects non-zero padding', () => {
    expect(() => convertBits([31], 5, 8, false)).toThrow(DecodeError);
  });
});
