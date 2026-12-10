import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { DecodeError } from '../src/core/errors.js';
import {
  decodeBase58,
  decodeBase58Check,
  encodeBase58,
  encodeBase58Check
} from '../src/core/encoding/base58.js';
import { fromHex, toHex } from '../src/core/encoding/bytes.js';

/*
 * Bitcoin Core's base58 vectors ([hex, base58] pairs):
 * https://github.com/bitcoin/bitcoin/blob/5dd3a0d8a899e4c7263d5b999135f4d7584e1244/src/test/data/base58_encode_decode.json
 *   sha256 20d51011f49339714c28b9244cc5238f4c78bb9206dc8fc61500aed6fc2682ca
 */
const vectors = JSON.parse(
  readFileSync(new URL('vectors/base58_encode_decode.json', import.meta.url), 'utf8')
) as [string, string][];

test('vector file has entries', () => {
  expect(vectors.length).toBe(21);
});

describe('Bitcoin Core base58_encode_decode.json', () => {
  test.each(vectors)('%s <-> %s', (hex, b58) => {
    expect(encodeBase58(fromHex(hex))).toBe(b58);
    expect(toHex(decodeBase58(b58))).toBe(hex.toLowerCase());
  });
});

describe('base58', () => {
  test('rejects characters outside the alphabet', () => {
    for (const c of ['0', 'O', 'I', 'l', ' ', '+']) {
      expect(() => decodeBase58(`2g${c}`)).toThrow(`Contains "${c}", which base58 does not use.`);
    }
  });
});

describe('base58check', () => {
  // P2PKH mainnet address from Core's key_io_valid.json (version 00 + hash160).
  const addr = '1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo';
  const payload = '00a31c06bd463e3923bc1aadbde48b16976c080717';

  test('decodes and encodes', () => {
    expect(toHex(decodeBase58Check(addr))).toBe(payload);
    expect(encodeBase58Check(fromHex(payload))).toBe(addr);
  });

  test('rejects a changed character', () => {
    expect(() => decodeBase58Check('1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mp')).toThrow(
      'Checksum does not match'
    );
  });

  test('rejects input shorter than the checksum', () => {
    expect(() => decodeBase58Check('2g')).toThrow(DecodeError);
  });
});
