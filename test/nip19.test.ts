import { describe, expect, test } from 'bun:test';
import { DecodeError } from '../src/core/errors.js';
import { bytesToWords, encode } from '../src/core/encoding/bech32.js';
import { fromHex } from '../src/core/encoding/bytes.js';
import { npubDecode, npubEncode } from '../src/core/encoding/nip19.js';

/*
 * NIP-19 examples:
 * https://github.com/nostr-protocol/nips/blob/7d9908018eabb260e794174349e834199030bfd1/19.md
 */
const vectors: [string, string][] = [
  [
    '3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d',
    'npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6'
  ],
  [
    '7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e',
    'npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg'
  ]
];

describe('NIP-19 examples', () => {
  test.each(vectors)('%s <-> %s', (hex, npub) => {
    expect(npubEncode(hex)).toBe(npub);
    expect(npubEncode(fromHex(hex))).toBe(npub);
    expect(npubDecode(npub)).toBe(hex);
    expect(npubDecode(npub.toUpperCase())).toBe(hex);
  });

  test('upper-case hex encodes the same', () => {
    expect(npubEncode(vectors[0]![0].toUpperCase())).toBe(vectors[0]![1]);
  });

  test('nsec is refused without echoing the key', () => {
    const nsec = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
    expect(() => npubDecode(nsec)).toThrow(
      'This is a Nostr private key (nsec), not a public key. Do not share it.'
    );
  });
});

describe('errors', () => {
  test('other prefixes', () => {
    const nprofile =
      'nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gpp4mhxue69uhhytnc9e3k7mgpz4mhxue69uhkg6nzv9ejuumpv34kytnrdaksjlyr9p';
    expect(() => npubDecode(nprofile)).toThrow(DecodeError);
    const note = encode('note', bytesToWords(new Uint8Array(32)), 'bech32');
    expect(() => npubDecode(note)).toThrow('Prefix is "note", expected "npub".');
  });

  test('wrong length', () => {
    const short = encode('npub', bytesToWords(new Uint8Array(31)), 'bech32');
    expect(() => npubDecode(short)).toThrow('Holds 31 bytes; an npub holds 32.');
    expect(() => npubEncode('ab')).toThrow('A Nostr public key is 64 hex characters.');
    expect(() => npubEncode(new Uint8Array(33))).toThrow('A Nostr public key is 32 bytes, not 33.');
  });

  test('bech32m checksum', () => {
    const m = encode('npub', bytesToWords(new Uint8Array(32)), 'bech32m');
    expect(() => npubDecode(m)).toThrow('Uses a bech32m checksum; npub uses bech32.');
  });

  test('typo', () => {
    expect(() => npubDecode(vectors[0]![1].slice(0, -1) + '7')).toThrow('Checksum does not match');
  });
});
