/**
 * BOLT11 vectors from BOLT #11 "Examples" and "Examples of Invalid Invoices":
 * https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/11-payment-encoding.md#examples
 * The invoice strings are in test/vectors/bolt11-examples.json, a verbatim copy of
 * https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/bolt11/invoice-test.json
 * The decoded values below are copied from the breakdowns in the spec text.
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { DecodeError } from '../src/core/errors.js';
import { decode, encode, convertBits, wordsToBytes } from '../src/core/encoding/bech32.js';
import { fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import {
  decodeInvoice,
  descriptionHashMatches,
  expiresAt,
  type Invoice
} from '../src/core/encoding/bolt11.js';

interface Vector {
  description: string;
  valid: boolean;
  invoice: string;
}

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/bolt11-examples.json', import.meta.url), 'utf8')
) as Vector[];

function vector(prefix: string): string {
  const v = vectors.find((x) => x.description.startsWith(prefix));
  if (!v) throw new Error(`no vector starting with "${prefix}"`);
  return v.invoice;
}

// "NB: all the following examples are signed with priv_key=e126f6…b734" and
// "All invoices contain a payment_secret=1111…1111 unless otherwise noted."
const PRIV_KEY = fromHex('e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734');
const PAYEE = '03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad';
const SECRET = '11'.repeat(32);
const HASH = '0001020304050607080900010203040506070809000102030405060708090102';
const TS = 1496314658;
const CAKE =
  'One piece of chocolate cake, one icecream cone, one pickle, one slice of swiss cheese, one slice of salami, one lollypop, one piece of cherry pie, one sausage, one cupcake, and one slice of watermelon';
const CAKE_HASH = '3925b6f67e2c340036ed12093dd44e0368df1b6ea26c53dbe4811f58fd5db8c1';

const hex = (b: Uint8Array | undefined): string | undefined => (b ? toHex(b) : undefined);

function common(inv: Invoice): void {
  expect(toHex(inv.paymentHash)).toBe(HASH);
  expect(toHex(inv.paymentSecret)).toBe(SECRET);
  expect(toHex(inv.payee)).toBe(PAYEE);
  expect(inv.payeeFromField).toBe(false);
}

/** Program bytes from the breakdown's bech32 characters (after the version character). */
function programFromChars(chars: string): string {
  const { words } = decode(
    encode(
      'x',
      [...chars].map((c) => 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.indexOf(c)),
      'bech32'
    )
  );
  return toHex(wordsToBytes(words));
}

/** Witness program of a segwit address from the spec. */
function witnessProgram(address: string): { version: number; program: string } {
  const { words } = decode(address);
  return { version: words[0]!, program: toHex(wordsToBytes(words.slice(1))) };
}

describe('BOLT #11 valid examples', () => {
  test('donation of any amount', () => {
    const inv = decodeInvoice(vector('Please make a donation'));
    common(inv);
    expect(inv.network).toBe('mainnet');
    expect(inv.hrp).toBe('lnbc');
    expect(inv.amountMsat).toBeUndefined();
    expect(inv.timestamp).toBe(TS);
    expect(inv.description).toBe('Please consider supporting this project');
    expect(inv.descriptionHash).toBeUndefined();
    expect(inv.features).toEqual([8, 14]);
    expect(inv.expiry).toBe(3600);
    expect(inv.minFinalCltvExpiryDelta).toBe(18);
    expect(inv.fallbacks).toEqual([]);
    expect(inv.routes).toEqual([]);
    expect(inv.metadata).toBeUndefined();
    expect(toHex(inv.signature.compact)).toBe(
      '8d3ce9e28357337f62da0162d9454df827f83cfe499aeb1c1db349d4d81127425e434ca29929406c23bba1ae8ac6ca32880b38d4bf6ff874024cac34ba9625f1'
    );
    expect(inv.signature.recovery).toBe(1);
    expect(expiresAt(inv)).toBe(TS + 3600);
  });

  test('$3 for a cup of coffee within one minute', () => {
    const inv = decodeInvoice(vector('Please send $3 for a cup of coffee'));
    common(inv);
    expect(inv.amountMsat).toBe(250_000_000n); // 2500u
    expect(inv.description).toBe('1 cup coffee');
    expect(inv.expiry).toBe(60);
    expect(expiresAt(inv)).toBe(TS + 60);
    expect(inv.features).toEqual([8, 14]);
    expect(toHex(inv.signature.compact)).toBe(
      'e59e3ffbd3945e4334879158d31e89b076dff54f3fa7979ae79df2db9dcaf5896cbfe1a478b8d2307e92c88139464cb7e6ef26e414c4abe33337961ddc5e8ab1'
    );
    expect(inv.signature.recovery).toBe(1);
  });

  test('UTF-8 description', () => {
    const inv = decodeInvoice(vector('Please send 0.0025 BTC for a cup of nonsense'));
    common(inv);
    expect(inv.amountMsat).toBe(250_000_000n);
    expect(inv.description).toBe('ナンセンス 1杯');
    expect(inv.expiry).toBe(60);
  });

  test('hashed description', () => {
    const inv = decodeInvoice(vector('Now send $24'));
    common(inv);
    expect(inv.amountMsat).toBe(2_000_000_000n); // 20m
    expect(inv.description).toBeUndefined();
    expect(hex(inv.descriptionHash)).toBe(CAKE_HASH);
    expect(descriptionHashMatches(inv, CAKE)).toBe(true);
    expect(descriptionHashMatches(inv, CAKE + ' ')).toBe(false);
    expect(toHex(inv.signature.compact)).toBe(
      'f67a5f696648fa4fb102e1a07b230e54722f8e024cee71e80b4847ac191da3fb2d2cdb28cc32344d7e9a9cf5c9b6a0ee0582ae46e9938b9c81e344a4dbb5289d'
    );
  });

  test('testnet with a P2PKH fallback', () => {
    const inv = decodeInvoice(vector('The same, on testnet'));
    common(inv);
    expect(inv.network).toBe('testnet');
    expect(inv.hrp).toBe('lntb20m');
    expect(inv.amountMsat).toBe(2_000_000_000n);
    expect(hex(inv.descriptionHash)).toBe(CAKE_HASH);
    expect(inv.fallbacks).toHaveLength(1);
    expect(inv.fallbacks[0]!.version).toBe(17);
    expect(inv.fallbacks[0]!.kind).toBe('p2pkh');
    expect(toHex(inv.fallbacks[0]!.program)).toBe(
      programFromChars('x9et2e20v6pu37c5d9vax37wxq72un98')
    );
  });

  test('mainnet with a P2PKH fallback and route hints', () => {
    const inv = decodeInvoice(
      vector('On mainnet, with fallback address 1RustyRX2oai4EYYDpQGWvEL62BBGqN9T')
    );
    common(inv);
    expect(inv.fallbacks.map((f) => [f.kind, toHex(f.program)])).toEqual([
      ['p2pkh', programFromChars('qjmp7lwpagxun9pygexvgpjdc4jdj85f')]
    ]);
    expect(inv.routes).toHaveLength(1);
    expect(inv.routes[0]!.map((h) => ({ ...h, pubkey: toHex(h.pubkey) }))).toEqual([
      {
        pubkey: '029e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255',
        shortChannelId: '66051x263430x1800',
        feeBaseMsat: 1,
        feeProportionalMillionths: 20,
        cltvExpiryDelta: 3
      },
      {
        pubkey: '039e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255',
        shortChannelId: '197637x395016x2314',
        feeBaseMsat: 2,
        feeProportionalMillionths: 30,
        cltvExpiryDelta: 4
      }
    ]);
    expect(inv.signature.recovery).toBe(0);
  });

  test('P2SH fallback', () => {
    const inv = decodeInvoice(vector('On mainnet, with fallback (P2SH)'));
    common(inv);
    expect(inv.fallbacks.map((f) => [f.version, f.kind, toHex(f.program)])).toEqual([
      [18, 'p2sh', programFromChars('3a24vwu6r8ejrss3axul8rxldph2q7z9')]
    ]);
  });

  test.each([
    ['P2WPKH', 'p2wpkh', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
    ['P2WSH', 'p2wsh', 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3'],
    ['P2TR', 'p2tr', 'bc1pptdvg0d2nj99568qn6ssdy4cygnwuxgw2ukmnwgwz7jpqjz2kszse2s3lm']
  ] as const)('%s fallback', (label, kind, address) => {
    const inv = decodeInvoice(vector(`On mainnet, with fallback (${label})`));
    common(inv);
    const want = witnessProgram(address);
    expect(
      inv.fallbacks.map((f) => ({ version: f.version, kind: f.kind, program: toHex(f.program) }))
    ).toEqual([{ ...want, kind }]);
  });

  test('pico-BTC amount, week expiry, cltv delta and a route hint', () => {
    const inv = decodeInvoice(vector('Please send 0.00967878534 BTC'));
    expect(toHex(inv.payee)).toBe(PAYEE);
    expect(inv.amountMsat).toBe(967_878_534n);
    expect(inv.timestamp).toBe(1572468703);
    expect(toHex(inv.paymentHash)).toBe(
      '462264ede7e14047e9b249da94fefc47f41f7d02ee9b091815a5506bc8abf75f'
    );
    expect(inv.description).toBe(
      'Blockstream Store: 88.85 USD for Blockstream Ledger Nano S x 1, "Back In My Day" Sticker x 2, "I Got Lightning Working" Sticker x 2 and 1 more items'
    );
    expect(inv.expiry).toBe(604800);
    expect(inv.minFinalCltvExpiryDelta).toBe(10);
    expect(inv.routes.map((r) => r.map((h) => ({ ...h, pubkey: toHex(h.pubkey) })))).toEqual([
      [
        {
          pubkey: '03d06758583bb5154774a6eb221b1276c9e82d65bbaceca806d90e20c108f4b1c7',
          shortChannelId: '589390x3312x1',
          feeBaseMsat: 1000,
          feeProportionalMillionths: 2500,
          cltvExpiryDelta: 40
        }
      ]
    ]);
  });

  test.each([
    ['Please send $30 for coffee beans'],
    ['Same, but all upper case'],
    ['Same, but including fields which must be ignored']
  ])('coffee beans with features 8, 14 and 99: %s', (prefix) => {
    const inv = decodeInvoice(vector(prefix));
    common(inv);
    expect(inv.hrp).toBe('lnbc25m');
    expect(inv.amountMsat).toBe(2_500_000_000n);
    expect(inv.description).toBe('coffee beans');
    expect(inv.features).toEqual([8, 14, 99]);
    expect(inv.fallbacks).toEqual([]); // the type 19 fallback is skipped
  });

  test('payment metadata', () => {
    const inv = decodeInvoice(vector('Please send 0.01 BTC with payment metadata'));
    common(inv);
    expect(inv.amountMsat).toBe(1_000_000_000n);
    expect(inv.description).toBe('payment metadata inside');
    expect(hex(inv.metadata)).toBe('01fafaf0');
    expect(inv.features).toEqual([8, 14, 48]);
  });

  test('public-key recovery with a high-S signature', () => {
    const inv = decodeInvoice(vector('Public-key recovery with high-S'));
    expect(toHex(inv.paymentHash)).toBe(HASH);
    expect(inv.description).toBe('Please consider supporting this project');
    expect(toHex(inv.signature.compact)).toBe(
      '8d3ce9e28357337f62da0162d9454df827f83cfe499aeb1c1db349d4d8112742a1bcb35d66d6bf93dc445e51753935cc32a3a411efd8a7c7bd85b25815a01b50'
    );
    expect(inv.signature.recovery).toBe(1);
    // The spec gives no payee for this one. Recovery from the high-S signature with the
    // same recovery id lands on a different key than the low-S original; it must verify.
    const msgHash = fromHex('6daf4d488be41ce7cbb487cab1ef2975e5efcea879b20d421f0ef86b07cbb987');
    expect(
      secp256k1.verify(inv.signature.compact, msgHash, inv.payee, { prehash: false, lowS: false })
    ).toBe(true);
    expect(toHex(inv.payee)).not.toBe(PAYEE);
  });

  test('signing hash matches the spec breakdown', () => {
    // "hex of SHA256 of the preimage" for the donation and coffee examples.
    for (const [prefix, h] of [
      [
        'Please make a donation',
        '6daf4d488be41ce7cbb487cab1ef2975e5efcea879b20d421f0ef86b07cbb987'
      ],
      [
        'Please send $3 for a cup of coffee',
        '047e24bf270b25d42a56d57b2578faa3a10684641bab817c2851a871cb41dbc0'
      ],
      ['Now send $24', 'e2ffa444e2979edb639fbdaa384638683ba1a5240b14dd7a150e45a04eea261d']
    ] as const) {
      const inv = decodeInvoice(vector(prefix));
      expect(
        secp256k1.verify(inv.signature.compact, fromHex(h), inv.payee, { prehash: false })
      ).toBe(true);
    }
  });

  test('every valid vector in invoice-test.json decodes', () => {
    const valid = vectors.filter((v) => v.valid);
    expect(valid).toHaveLength(16);
    for (const v of valid) {
      const payee = toHex(decodeInvoice(v.invoice).payee);
      if (!v.description.startsWith('Public-key recovery with high-S')) expect(payee).toBe(PAYEE);
    }
  });
});

describe('BOLT #11 invalid examples', () => {
  const invalid = vectors.filter((v) => !v.valid);

  test('there are 15', () => {
    expect(invalid).toHaveLength(15);
  });

  test.each(invalid.map((v) => [v.description, v.invoice] as const))('%s', (_, invoice) => {
    expect(() => decodeInvoice(invoice)).toThrow(DecodeError);
  });

  test.each([
    ['Same, but adding invalid unknown feature 100', /feature bit 100/],
    ['Same, but with an `n` field of invalid length', /payee node id \(n\) field is 52 characters/],
    ['Missing required `p` field', /no payment hash/],
    ['Two distinct p fields', /more than one payment hash/],
    ['The same p field twice', /more than one payment hash/],
    ['Two distinct s fields', /more than one payment secret/],
    ['Bech32 checksum is invalid', /Checksum/],
    ['Malformed bech32 string (no 1)', /separator/],
    ['Malformed bech32 string (mixed case)', /Mixes upper and lower case/],
    ['Signature is not recoverable', /no public key can be recovered/],
    ['String is too short', /Too short/],
    ['Invalid multiplier', /not a number followed by m, u, n or p/],
    ['Invalid sub-millisatoshi precision', /fraction of a millisatoshi/],
    ['Missing required `s` field', /no payment secret/],
    // This vector also repeats its s field, which now fails first; see the derived high-S test.
    ['Non canonical signature (high-S)', /more than one payment secret/]
  ])('%s: says why', (prefix, message) => {
    expect(() => decodeInvoice(vector(prefix))).toThrow(message);
  });
});

/**
 * Not spec vectors: the donation example re-signed under other prefixes with the
 * spec's priv_key, to cover the signet and regtest prefixes and the `n` field.
 */
describe('derived from the donation example', () => {
  const base = decode(vector('Please make a donation'), false);
  const body = base.words.slice(0, -104);

  function sign(hrp: string, words: number[]): string {
    const msg = sha256(Uint8Array.from([...utf8(hrp), ...convertBits(words, 5, 8, true)]));
    const rec = secp256k1.sign(msg, PRIV_KEY, { prehash: false, format: 'recovered' });
    const sig = Uint8Array.from([...rec.slice(1), rec[0]!]);
    return encode(hrp, [...words, ...convertBits(sig, 8, 5, true)], 'bech32');
  }

  test.each([
    ['lntbs10u', 'signet', 1_000_000n],
    ['lnbcrt', 'regtest', undefined],
    ['lnbcrt5n', 'regtest', 500n],
    ['lnbc20p', 'mainnet', 2n]
  ] as const)('%s', (hrp, network, amount) => {
    const inv = decodeInvoice(sign(hrp, body));
    expect(inv.network).toBe(network);
    expect(inv.amountMsat).toBe(amount);
    expect(toHex(inv.payee)).toBe(PAYEE);
  });

  test('unknown prefix fails', () => {
    expect(() => decodeInvoice(sign('lnxy', body))).toThrow(/Unknown network prefix/);
  });

  test('n field: verified, and the payee comes from it', () => {
    const n = [19, 1, 21, ...convertBits(fromHex(PAYEE), 8, 5, true)];
    const inv = decodeInvoice(sign('lnbc', [...body, ...n]));
    expect(inv.payeeFromField).toBe(true);
    expect(toHex(inv.payee)).toBe(PAYEE);
  });

  test('n field naming another node fails', () => {
    const other = '02' + PAYEE.slice(2);
    const n = [19, 1, 21, ...convertBits(fromHex(other), 8, 5, true)];
    expect(() => decodeInvoice(sign('lnbc', [...body, ...n]))).toThrow(
      /does not match the payee node id/
    );
  });

  test('a tampered field breaks key recovery or changes the payee', () => {
    const inv = decodeInvoice(vector('Please make a donation'));
    // Re-attach the original signature to a different amount.
    const tampered = encode('lnbc1m', base.words, 'bech32');
    const out = decodeInvoice(tampered);
    expect(toHex(out.payee)).not.toBe(toHex(inv.payee));
  });

  function highS(invoice: string): string {
    const { hrp, words } = decode(invoice, false);
    const sig = wordsToBytes(words.slice(-104));
    const s = BigInt('0x' + toHex(sig.slice(32, 64)));
    const flipped = fromHex((secp256k1.Point.CURVE().n - s).toString(16).padStart(64, '0'));
    sig.set(flipped, 32);
    return encode(hrp, [...words.slice(0, -104), ...convertBits(sig, 8, 5, true)], 'bech32');
  }

  test('high-S signature with an n field fails', () => {
    const n = [19, 1, 21, ...convertBits(fromHex(PAYEE), 8, 5, true)];
    const lowS = sign('lnbc', [...body, ...n]);
    expect(toHex(decodeInvoice(lowS).payee)).toBe(PAYEE);
    expect(() => decodeInvoice(highS(lowS))).toThrow(/high S value/);
  });

  test('high-S signature without an n field is accepted', () => {
    expect(() => decodeInvoice(highS(sign('lnbc', body)))).not.toThrow();
  });

  test.each([
    ['a control character', 'tab\there', /U\+0009/],
    ['a format character', 'zero\u200bwidth', /U\+200B/],
    ['a line separator', 'one\u2028two', /U\+2028/]
  ])('description with %s fails', (_, text, message) => {
    const bytes = utf8(text);
    const d = convertBits(bytes, 8, 5, true);
    // Swap the donation's d field (tag 13, 63 words, starting after timestamp, s and p).
    const start = 7 + 55 + 55;
    expect(body[start]).toBe(13);
    const words = [
      ...body.slice(0, start),
      13,
      d.length >> 5,
      d.length & 31,
      ...d,
      ...body.slice(start + 3 + 63)
    ];
    expect(() => decodeInvoice(sign('lnbc', words))).toThrow(message);
  });

  test('description hash check is false without an h field', () => {
    const inv = decodeInvoice(vector('Please make a donation'));
    expect(descriptionHashMatches(inv, 'Please consider supporting this project')).toBe(false);
  });
});
