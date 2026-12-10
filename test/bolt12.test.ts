/**
 * BOLT12 offer tests against the official vectors, saved unchanged:
 * - test/vectors/bolt12-offers-test.json from
 *   https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/bolt12/offers-test.json
 * - test/vectors/bolt12-format-string-test.json from
 *   https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/bolt12/format-string-test.json
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { DecodeError } from '../src/core/errors.js';
import { bytesToWords, decodeNoChecksum, wordsToBytes } from '../src/core/encoding/bech32.js';
import { concat, fromHex, toHex } from '../src/core/encoding/bytes.js';
import { encodeBigSize } from '../src/core/encoding/tlv.js';
import {
  currencyExponent,
  decodeOffer,
  formatOfferAmount,
  offerChainNames,
  offerProblems,
  type Offer
} from '../src/core/encoding/bolt12.js';

function vectors<T>(file: string): T[] {
  return JSON.parse(readFileSync(new URL(`./vectors/${file}`, import.meta.url), 'utf8')) as T[];
}

interface FormatVector {
  comment: string;
  valid: boolean;
  string: string;
}

interface OfferVector {
  description: string;
  valid: boolean;
  bolt12: string;
  'field info'?: string;
  fields?: { type: number; length: number; hex: string }[];
}

const formats = vectors<FormatVector>('bolt12-format-string-test.json');
const offers = vectors<OfferVector>('bolt12-offers-test.json');

/** A fixed clock so expiry checks don't depend on when the tests run. */
const NOW = new Date('2026-12-10T00:00:00Z');

function byDescription(description: string): Offer {
  const v = offers.find((o) => o.description === description);
  if (!v) throw new Error(`No vector "${description}".`);
  return decodeOffer(v.bolt12);
}

const hex = (b: Uint8Array | undefined) => (b === undefined ? undefined : toHex(b));

describe('format strings (format-string-test.json)', () => {
  test('vector count', () => expect(formats.length).toBe(12));

  const reference = decodeOffer(formats[0]!.string).records;
  for (const v of formats) {
    test(`${v.valid ? 'valid' : 'invalid'}: ${v.comment}: ${JSON.stringify(v.string.slice(0, 16))}`, () => {
      if (v.valid) {
        const offer = decodeOffer(v.string);
        expect(offer.records).toEqual(reference);
        expect(offerProblems(offer, { now: NOW })).toEqual([]);
      } else {
        expect(() => decodeOffer(v.string)).toThrow(DecodeError);
      }
    });
  }
});

describe('valid offers (offers-test.json)', () => {
  const valid = offers.filter((o) => o.valid);
  test('vector count', () => expect(valid.length).toBe(20));

  for (const v of valid) {
    test(v.description, () => {
      const offer = decodeOffer(v.bolt12);
      expect(
        offer.records.map((r) => ({
          type: Number(r.type),
          length: r.value.length,
          hex: toHex(r.value)
        }))
      ).toEqual(v.fields!);
      expect(offerProblems(offer, { now: NOW })).toEqual([]);
    });
  }

  test('minimal offer: issuer id only, mainnet implied', () => {
    const o = byDescription('Minimal bolt12 offer');
    expect(hex(o.issuerId)).toBe(
      '02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619'
    );
    expect(o.chains).toBeUndefined();
    expect(offerChainNames(o)).toEqual(['mainnet']);
    expect(formatOfferAmount(o)).toBe('any amount');
    expect(o.description).toBeUndefined();
  });

  test('description', () => {
    expect(byDescription('with description (but no amount)').description).toBe('Test vectors');
  });

  test('chains are named', () => {
    expect(offerChainNames(byDescription('for testnet'))).toEqual(['testnet']);
    expect(offerChainNames(byDescription('for bitcoin (redundant)'))).toEqual(['mainnet']);
    expect(offerChainNames(byDescription('for bitcoin or liquidv1'))).toEqual([
      'liquidv1',
      'mainnet'
    ]);
  });

  test('metadata', () => {
    expect(hex(byDescription('with metadata').metadata)).toBe('00'.repeat(16));
  });

  test('amount in msat and in a currency', () => {
    const msat = byDescription('with amount');
    expect(msat.amount).toBe(10000n);
    expect(msat.currency).toBeUndefined();
    expect(formatOfferAmount(msat)).toBe('10000 msat (10 sat)');

    const usd = byDescription('with currency');
    expect(usd.currency).toBe('USD');
    expect(usd.amount).toBe(10000n);
    expect(formatOfferAmount(usd)).toBe('USD 100.00');
  });

  test('expiry', () => {
    const o = byDescription('with expiry');
    expect(o.absoluteExpiry).toBe(0x7a4297d8n);
    expect(offerProblems(o, { now: new Date(Number(0x7a4297d8n + 1n) * 1000) })).toEqual([
      'Expired at 2034-12-31T13:30:00Z.'
    ]);
  });

  test('issuer', () => {
    expect(byDescription('with issuer').issuer).toBe('https://bolt12.org BOLT12 industries');
  });

  test('quantity', () => {
    expect(byDescription('with quantity').quantityMax).toBe(5n);
    expect(byDescription('with unlimited (or unknown) quantity').quantityMax).toBe(0n);
    expect(byDescription('with single quantity (weird but valid)').quantityMax).toBe(1n);
  });

  test('odd feature bit', () => {
    expect(byDescription('with feature').features?.bits).toEqual([99]);
  });

  test('blinded path via a node id', () => {
    const o = byDescription('with blinded path via Bob (0x424242...), path_key 020202...');
    expect(o.paths).toHaveLength(1);
    const p = o.paths![0]!;
    expect(p.introduction).toEqual({
      kind: 'node_id',
      nodeId: Uint8Array.from(
        Buffer.from('0324653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c', 'hex')
      )
    });
    expect(toHex(p.pathKey)).toBe('02'.repeat(33));
    expect(p.hops.map((h) => h.encryptedDataLength)).toEqual([16, 8]);
    expect(p.hops.map((h) => toHex(h.blindedNodeId))).toEqual(['02'.repeat(33), '02'.repeat(33)]);
  });

  test('blinded path via a channel end (sciddir)', () => {
    const p = byDescription('same, with blinded path first_node_id using sciddir').paths![0]!;
    expect(p.introduction).toEqual({ kind: 'sciddir', shortChannelId: '0x0x42', direction: 0 });
    expect(p.hops).toHaveLength(2);
  });

  test('paths without an issuer id', () => {
    const o = byDescription(
      'with no issuer_id and blinded path via Bob (0x424242...), path_key 020202...'
    );
    expect(o.issuerId).toBeUndefined();
    expect(o.paths).toHaveLength(1);
  });

  test('two paths, the second via 1x2x3 direction 1', () => {
    const o = byDescription(
      '... and with second blinded path via 1x2x3 (direction 1), path_key 020202...'
    );
    expect(o.paths).toHaveLength(2);
    expect(o.paths![1]!.introduction).toEqual({
      kind: 'sciddir',
      shortChannelId: '1x2x3',
      direction: 1
    });
    expect(o.paths![1]!.hops.map((h) => h.encryptedDataLength)).toEqual([16, 8]);
  });

  test('unknown odd fields are listed and allowed', () => {
    expect(byDescription('unknown odd field').unknownTypes).toEqual([33n]);
    expect(byDescription('unknown odd experimental field').unknownTypes).toEqual([1000000033n]);
  });
});

/**
 * How each invalid vector is caught: `throw` means decodeOffer rejects it,
 * otherwise the offer decodes and offerProblems returns exactly these sentences.
 */
const INVALID: Record<string, 'throw' | string[]> = {
  'Malformed: fields out of order': 'throw',
  // The vector encodes type 72 (0x48), not 78; both are unknown and even.
  'Malformed: unknown even TLV type 78': [
    'Has field type 72, which is unknown and even, so wallets must refuse it.'
  ],
  'Malformed: empty': 'throw',
  'Malformed: truncated at type': 'throw',
  'Malformed: truncated in length': 'throw',
  'Malformed: truncated after length': 'throw',
  'Malformed: truncated in description': 'throw',
  'Malformed: invalid offer_chains length': 'throw',
  'Malformed: truncated currency UTF-8': [
    'offer_currency is not valid UTF-8.',
    'Sets a currency (�) but no amount.'
  ],
  'Malformed: invalid currency UTF-8': ['offer_currency is not valid UTF-8.'],
  'Malformed: truncated description UTF-8': ['offer_description is not valid UTF-8.'],
  'Malformed: invalid description UTF-8': ['offer_description is not valid UTF-8.'],
  'Malformed: truncated offer_paths': 'throw',
  // This and the next four leave out the offer_paths length byte, so they fail
  // TLV parsing first. The "repaired" tests below put the length back.
  'Malformed: zero num_hops in blinded_path': 'throw',
  'Malformed: truncated onionmsg_hop in blinded_path': 'throw',
  'Malformed: bad first_node_id in blinded_path': 'throw',
  'Malformed: bad path_key in blinded_path': 'throw',
  'Malformed: bad blinded_node_id in onionmsg_hop': 'throw',
  'Malformed: truncated issuer UTF-8': ['offer_issuer is not valid UTF-8.'],
  'Malformed: invalid issuer UTF-8': ['offer_issuer is not valid UTF-8.'],
  'Malformed: invalid offer_issuer_id': 'throw',
  'Contains type >= 80': [
    'Has field type 80, outside the ranges offers may use (1 to 79 and 1000000000 to 1999999999).'
  ],
  // These two write a 4-byte type after a 0xfd (2-byte) BigSize prefix, so
  // the TLV lengths no longer line up; see 'type ranges' below for the intended checks.
  'Contains type > 1999999999': 'throw',
  'Contains unknown even type (1000000002)': 'throw',
  'Contains unknown feature 122': ['offer_features sets unknown required feature bit 122.'],
  'Missing offer_description, but has offer_amount': [
    'Has an amount but no description; an offer with an amount must say what it is for.'
  ],
  'Missing offer_amount with offer_currency': ['Sets a currency (USD) but no amount.'],
  'Invalid: zero offer_amount': ['offer_amount is 0; it must be greater than zero.'],
  'Invalid: zero offer_amount with currency': ['offer_amount is 0; it must be greater than zero.'],
  'Missing offer_issuer_id and no offer_path': [
    'Has neither offer_issuer_id nor offer_paths, so there is no node to ask for an invoice.'
  ],
  'Second offer_path is empty': ['Blinded path 2 in offer_paths has no hops.'],
  'offer_chains with zero entries': ['offer_chains is present but lists no chains.'],
  'Bech32 padding exceeds 4-bit limit': 'throw'
};

describe('invalid offers (offers-test.json)', () => {
  const invalid = offers.filter((o) => !o.valid);
  test('vector count, and every vector has an expectation', () => {
    expect(invalid.length).toBe(33);
    expect(invalid.map((o) => o.description).sort()).toEqual(Object.keys(INVALID).sort());
  });

  for (const v of invalid) {
    test(v.description, () => {
      const expected = INVALID[v.description];
      if (expected === 'throw') {
        expect(() => decodeOffer(v.bolt12)).toThrow(DecodeError);
      } else {
        expect(offerProblems(decodeOffer(v.bolt12), { now: NOW })).toEqual(expected!);
      }
    });
  }

  test('structural errors read as sentences', () => {
    const message = (description: string) => {
      try {
        byDescription(description);
      } catch (e) {
        return (e as Error).message;
      }
      throw new Error('Did not throw.');
    };
    expect(message('Malformed: fields out of order')).toBe(
      'TLV type 10 comes after type 22; types must be in increasing order.'
    );
    expect(message('Malformed: invalid offer_issuer_id')).toBe(
      'The offer_issuer_id is not a valid public key.'
    );
    expect(message('Malformed: invalid offer_chains length')).toBe(
      'The offer_chains value is 1 bytes long; it must hold 32-byte chain hashes.'
    );
  });
});

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const toOffer = (bytes: Uint8Array) =>
  'lno1' +
  bytesToWords(bytes)
    .map((w) => CHARSET[w])
    .join('');

describe('blinded path vectors with the offer_paths length put back', () => {
  /**
   * Each of these vectors is: offer_description (7 bytes), the offer_paths type
   * byte 0x10 with no length, the path, then offer_issuer_id (35 bytes).
   */
  const repaired = (description: string): string => {
    const v = offers.find((o) => o.description === description)!;
    const b = wordsToBytes(decodeNoChecksum(v.bolt12).words);
    expect(b[7]).toBe(0x10);
    const path = b.slice(8, b.length - 35);
    return toOffer(
      concat(b.slice(0, 8), encodeBigSize(BigInt(path.length)), path, b.slice(b.length - 35))
    );
  };

  test('zero num_hops', () => {
    expect(
      offerProblems(decodeOffer(repaired('Malformed: zero num_hops in blinded_path')))
    ).toEqual(['Blinded path 1 in offer_paths has no hops.']);
  });

  const throwing: [string, string][] = [
    [
      'Malformed: truncated onionmsg_hop in blinded_path',
      'The offer_paths value ends partway through the encrypted data length of hop 1 of path 1.'
    ],
    [
      'Malformed: bad first_node_id in blinded_path',
      'In offer_paths, the first node id of path 1 is not a valid public key.'
    ],
    [
      'Malformed: bad path_key in blinded_path',
      'In offer_paths, the path key of path 1 is not a valid public key.'
    ],
    [
      'Malformed: bad blinded_node_id in onionmsg_hop',
      'In offer_paths, the blinded node id of hop 1 of path 1 is not a valid public key.'
    ]
  ];
  for (const [description, message] of throwing) {
    test(description, () => {
      expect(() => decodeOffer(repaired(description))).toThrow(message);
    });
  }
});

describe('type ranges', () => {
  const issuerId = fromHex('02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619');
  const record = (type: bigint, value: Uint8Array) =>
    concat(encodeBigSize(type), encodeBigSize(BigInt(value.length)), value);
  const withExtra = (type: bigint) =>
    decodeOffer(toOffer(concat(record(22n, issuerId), record(type, new Uint8Array(1)))));

  test('types past 1999999999 are refused, odd or even', () => {
    for (const t of [2000000000n, 2000000001n]) {
      expect(offerProblems(withExtra(t))).toEqual([
        `Has field type ${t}, outside the ranges offers may use (1 to 79 and 1000000000 to 1999999999).`
      ]);
    }
  });

  test('unknown even experimental types are refused, odd ones allowed', () => {
    expect(offerProblems(withExtra(1000000002n))).toEqual([
      'Has field type 1000000002, which is unknown and even, so wallets must refuse it.'
    ]);
    expect(offerProblems(withExtra(1000000003n))).toEqual([]);
    expect(offerProblems(withExtra(79n))).toEqual([]);
  });

  test('signature-range types are outside the offer ranges', () => {
    expect(offerProblems(withExtra(241n))).toHaveLength(1);
  });
});

describe('other inputs', () => {
  test('a different prefix is named', () => {
    expect(() => decodeOffer('lni1qqqq')).toThrow(
      'Starts with "lni1", but BOLT12 offers start with "lno1".'
    );
  });

  test('"++" is not a join', () => {
    expect(() =>
      decodeOffer('ln++o1zcss9mk8y3wkklfvevcrszlmu23kfrxh49px20665dqwmn4p72pksese')
    ).toThrow('Has two "+" joins in a row.');
  });

  test('currency exponents', () => {
    expect(currencyExponent('USD')).toBe(2);
    expect(currencyExponent('JPY')).toBe(0);
    expect(currencyExponent('KWD')).toBe(3);
    expect(formatOfferAmount({ ...byDescription('with currency'), currency: 'JPY' })).toBe(
      'JPY 10000'
    );
    expect(formatOfferAmount({ ...byDescription('with currency'), currency: 'KWD' })).toBe(
      'KWD 10.000'
    );
    expect(formatOfferAmount({ ...byDescription('with currency'), amount: 5n })).toBe('USD 0.05');
  });

  test('text with control characters is a problem', () => {
    const o = { ...byDescription('with description (but no amount)'), description: 'a\u0007b' };
    expect(offerProblems(o)).toEqual([
      'offer_description contains control or formatting characters, which BOLT #1 forbids.'
    ]);
  });
});
