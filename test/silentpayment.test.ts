import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { DecodeError } from '../src/core/errors.js';
import { bytesToWords, encode } from '../src/core/encoding/bech32.js';
import { concat, fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import { MAX_LENGTH, decodeSilentPayment } from '../src/core/encoding/silentpayment.js';

/*
 * Official BIP 352 vectors, pinned to bitcoin/bips commit f2e3928d6b67712c05f50b615e020e9f67cce71f:
 * https://github.com/bitcoin/bips/blob/f2e3928d6b67712c05f50b615e020e9f67cce71f/bip-0352/send_and_receive_test_vectors.json
 * sha256 a5ffb35c55829c0bf03a767148781d3e8dbac0a97857b413e9eba036474365a3
 */
interface Recipient {
  address: string;
  scan_pub_key: string;
  spend_pub_key: string;
}
interface Vector {
  comment: string;
  sending: { given: { recipients: Recipient[] } }[];
  receiving: {
    given: { key_material: { scan_priv_key: string; spend_priv_key: string }; labels: number[] };
    expected: { addresses: string[] };
  }[];
}

const vectors = JSON.parse(
  readFileSync(
    new URL('./vectors/bip352_send_and_receive_test_vectors.json', import.meta.url),
    'utf8'
  )
) as Vector[];

const { Point } = secp256k1;

/** hash_tag(x) = SHA256(SHA256(tag) || SHA256(tag) || x), as in BIP 340. */
function taggedHash(tag: string, data: Uint8Array): Uint8Array {
  const t = sha256(utf8(tag));
  return sha256(concat(t, t, data));
}

function ser32(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

/** B_m = B_spend + hash_BIP0352/Label(ser256(b_scan) || ser32(m))·G */
function labelledSpendKey(bScan: Uint8Array, bSpendPub: Uint8Array, m: number): Uint8Array {
  const tweak = BigInt('0x' + toHex(taggedHash('BIP0352/Label', concat(bScan, ser32(m)))));
  return Point.fromBytes(bSpendPub).add(Point.BASE.multiply(tweak)).toBytes(true);
}

function address(
  hrp: string,
  version: number,
  payload: Uint8Array,
  variant: 'bech32' | 'bech32m' = 'bech32m'
): string {
  return encode(hrp, [version, ...bytesToWords(payload)], variant);
}

function expectFail(input: string, message: string | RegExp): void {
  let caught: unknown;
  try {
    decodeSilentPayment(input);
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(DecodeError);
  expect((caught as DecodeError).message).toMatch(message);
}

const recipients = [
  ...new Map(
    vectors.flatMap((v) => v.sending.flatMap((s) => s.given.recipients)).map((r) => [r.address, r])
  ).values()
];

describe('BIP 352 sending vectors: recipient addresses', () => {
  test('vectors are present', () => {
    expect(recipients.length).toBeGreaterThan(0);
  });

  test.each(recipients.map((r) => [r.address, r] as const))('%s', (addr, r) => {
    const got = decodeSilentPayment(addr);
    expect(got.network).toBe('mainnet');
    expect(got.version).toBe(0);
    expect(toHex(got.scanKey)).toBe(r.scan_pub_key);
    expect(toHex(got.spendKey)).toBe(r.spend_pub_key);
  });
});

const receiving = vectors.flatMap((v) =>
  v.receiving.map((r, i) => [`${v.comment} #${i}`, r] as const)
);

describe('BIP 352 receiving vectors: addresses from key material', () => {
  test.each(receiving)('%s', (_name, r) => {
    const bScan = fromHex(r.given.key_material.scan_priv_key);
    const bSpend = fromHex(r.given.key_material.spend_priv_key);
    const scanPub = secp256k1.getPublicKey(bScan, true);
    const spendPub = secp256k1.getPublicKey(bSpend, true);
    const spendKeys = [
      spendPub,
      ...r.given.labels.map((m) => labelledSpendKey(bScan, spendPub, m))
    ];

    // Derive every address from the keys and compare with the vector's list.
    const derived = spendKeys.map((k) => address('sp', 0, concat(scanPub, k)));
    expect([...derived].sort()).toEqual([...r.expected.addresses].sort());

    // Decode every listed address back to the keys.
    for (const addr of r.expected.addresses) {
      const got = decodeSilentPayment(addr);
      expect(got.network).toBe('mainnet');
      expect(got.version).toBe(0);
      expect(toHex(got.scanKey)).toBe(toHex(scanPub));
      expect(spendKeys.map(toHex)).toContain(toHex(got.spendKey));
    }
  });
});

// Keys from the first sending vector, used to build the cases below.
const first = recipients[0]!;
const scan = fromHex(first.scan_pub_key);
const spend = fromHex(first.spend_pub_key);
const keys = concat(scan, spend);

describe('valid forms', () => {
  test('tsp is a test network address', () => {
    const got = decodeSilentPayment(address('tsp', 0, keys));
    expect(got.network).toBe('test');
    expect(toHex(got.scanKey)).toBe(first.scan_pub_key);
    expect(toHex(got.spendKey)).toBe(first.spend_pub_key);
  });

  test('all upper case decodes', () => {
    const got = decodeSilentPayment(first.address.toUpperCase());
    expect(toHex(got.spendKey)).toBe(first.spend_pub_key);
  });

  test('versions 1 to 30 read the first 66 bytes and ignore the rest', () => {
    const extra = concat(keys, new Uint8Array(40).fill(0xab));
    for (const version of [1, 16, 30]) {
      const got = decodeSilentPayment(address('sp', version, extra));
      expect(got.version).toBe(version);
      expect(toHex(got.scanKey)).toBe(first.scan_pub_key);
      expect(toHex(got.spendKey)).toBe(first.spend_pub_key);
    }
    expect(decodeSilentPayment(address('sp', 1, keys)).version).toBe(1);
  });

  test('a 1023-character address is accepted', () => {
    // 'sp1' + version + data words + 6 checksum = 1023, so 1013 data words = 633 bytes (5065 bits).
    const addr = address('sp', 1, concat(keys, new Uint8Array(633 - 66)));
    expect(addr.length).toBe(MAX_LENGTH);
    expect(decodeSilentPayment(addr).version).toBe(1);
  });
});

describe('invalid addresses', () => {
  test('wrong prefix', () => {
    expectFail(address('bc', 0, keys), 'Starts with "bc1"');
    expectFail(address('tb', 0, keys), 'Starts with "tb1"');
    expectFail(address('sprt', 0, keys), 'Starts with "sprt1"');
  });

  test('bech32 checksum instead of bech32m', () => {
    expectFail(address('sp', 0, keys, 'bech32'), 'Uses the bech32 checksum');
  });

  test('checksum typo', () => {
    const addr = first.address;
    const last = addr.at(-1) === 'q' ? 'p' : 'q';
    expectFail(addr.slice(0, -1) + last, 'Checksum does not match');
  });

  test('mixed case', () => {
    expectFail(first.address.slice(0, 10) + first.address.slice(10).toUpperCase(), 'Mixes upper');
  });

  test('longer than 1023 characters', () => {
    const addr = address('sp', 1, concat(keys, new Uint8Array(634 - 66)));
    expect(addr.length).toBeGreaterThan(MAX_LENGTH);
    expectFail(addr, 'Longer than 1023 characters');
  });

  test('no version', () => {
    expectFail(encode('sp', [], 'bech32m'), 'Has no version');
  });

  test('version 31 is rejected even with valid keys', () => {
    expectFail(address('sp', 31, keys), 'version 31');
  });

  test('version 0 with 65 or 67 bytes', () => {
    expectFail(address('sp', 0, keys.slice(0, 65)), 'this one holds 65');
    expectFail(address('sp', 0, concat(keys, new Uint8Array(1))), 'this one holds 67');
  });

  test('later version with fewer than 66 bytes', () => {
    expectFail(address('sp', 1, keys.slice(0, 65)), 'Holds 65 bytes');
  });

  test('non-zero padding bits', () => {
    // 66 bytes = 528 bits = 106 words with 2 padding bits; set them.
    const words = [0, ...bytesToWords(keys)];
    words[words.length - 1]! |= 1;
    expectFail(encode('sp', words, 'bech32m'), 'padding');
  });

  test('scan key is not a point', () => {
    const bad = scan.slice();
    bad[0] = 0x04; // not a compressed prefix
    expectFail(address('sp', 0, concat(bad, spend)), 'scan key is not a valid');
    // x = p is outside the field.
    const p = fromHex('02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f');
    expectFail(address('sp', 0, concat(p, spend)), 'scan key is not a valid');
  });

  test('spend key is not a point', () => {
    // Find an x with no point on the curve: x^3 + 7 is not a square mod p.
    const P = Point.CURVE().p;
    const pow = (b: bigint, e: bigint): bigint => {
      let r = 1n;
      for (b %= P; e > 0n; e >>= 1n, b = (b * b) % P) if (e & 1n) r = (r * b) % P;
      return r;
    };
    let x = 1n;
    while (pow((x ** 3n + 7n) % P, (P - 1n) / 2n) === 1n) x++;
    const bad = concat(Uint8Array.of(0x02), fromHex(x.toString(16).padStart(64, '0')));
    expectFail(address('sp', 0, concat(scan, bad)), 'spend key is not a valid');
    expectFail(address('sp', 0, concat(scan, new Uint8Array(33))), 'spend key is not a valid');
  });

  test('versions 1 to 30 still check the keys', () => {
    const badScan = concat(Uint8Array.of(0x02), new Uint8Array(32).fill(0xff));
    expectFail(
      address('sp', 5, concat(badScan, spend, new Uint8Array(8))),
      'scan key is not a valid'
    );
  });
});
