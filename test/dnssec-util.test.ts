import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { p256, p384 } from '@noble/curves/nist.js';
import { concat, fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import { DecodeError } from '../src/core/errors.js';
import {
  algorithmName,
  digestTypeName,
  dsDigest,
  dsFor,
  dsMatchesKey,
  formatDs,
  isBannedByBip353,
  isWildcardExpansion,
  keyTag,
  rsaKeyBits,
  serialCompare,
  serialToUnix,
  signatureWindow,
  signedData
} from '../src/core/dns/dnssec-util.js';
import {
  nameToWire,
  parseMessage,
  TYPE,
  type Message,
  type RData,
  type ResourceRecord
} from '../src/core/dns/wire.js';

function fixture(name: string): Message {
  const text = readFileSync(new URL(`./vectors/dns/${name}.hex`, import.meta.url), 'utf8');
  const hex = text
    .split('\n')
    .filter((l) => !l.startsWith('#'))
    .join('')
    .trim();
  return parseMessage(fromHex(hex));
}

function b64(s: string): Uint8Array {
  return Uint8Array.from(atob(s.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
}

function u16(n: number): Uint8Array {
  return Uint8Array.of(n >> 8, n & 0xff);
}
function u32(n: number): Uint8Array {
  return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

/** DNSKEY rdata from presentation fields. */
function dnskey(flags: number, algorithm: number, key: string): Uint8Array {
  return concat(u16(flags), Uint8Array.of(3, algorithm), b64(key));
}

/** `20100909100439` → Unix seconds. */
function rrsigTime(s: string): number {
  const [y, mo, d, h, mi, se] = [0, 4, 6, 8, 10, 12].map((i, k) =>
    Number(s.slice(i, k === 0 ? 4 : i + 2))
  ) as [number, number, number, number, number, number];
  return Date.UTC(y, mo - 1, d, h, mi, se) / 1000;
}

/** Parses hand-built records through `parseMessage`, so they look like real answers. */
function records(...rrs: [string, number, number, Uint8Array][]): ResourceRecord[] {
  const body = rrs.map(([name, type, ttl, rdata]) =>
    concat(nameToWire(name), u16(type), u16(1), u32(ttl), u16(rdata.length), rdata)
  );
  const header = concat(u16(0), u16(0x8180), u16(0), u16(rrs.length), u16(0), u16(0));
  return parseMessage(concat(header, ...body)).answers;
}

function data<T extends RData['type']>(r: ResourceRecord, type: T): Extract<RData, { type: T }> {
  expect(r.data.type).toBe(type);
  return r.data as Extract<RData, { type: T }>;
}

/** Verifies an ECDSA RRSIG (algorithms 13 and 14) over `rrset` with a DNSKEY. */
function verifyEcdsa(rrsig: ResourceRecord, rrset: ResourceRecord[], key: ResourceRecord): boolean {
  const sig = data(rrsig, 'RRSIG');
  const k = data(key, 'DNSKEY');
  const curve = sig.algorithm === 13 ? p256 : sig.algorithm === 14 ? p384 : undefined;
  if (!curve) throw new Error(`algorithm ${sig.algorithm} not covered here`);
  const pub = concat(Uint8Array.of(4), k.publicKey);
  return curve.verify(sig.signature, signedData(rrsig, rrset), pub, { lowS: false });
}

// RFC 4034 §5.4 (DS digest type 1) and RFC 4509 §2.3 (digest type 2) share this key.
const RFC4034_KEY = dnskey(
  256,
  5,
  `AQOeiiR0GOMYkDshWoSKz9Xz fwJr1AYtsmx3TGkJaNXVbfi/ 2pHm822aJ5iI9BMzNXxeYCmZ
   DRD99WYwYqUSdjMmmAphXdvx egXd/M5+X7OrzKBaMbCVdFLU Uh6DhweJBjEVv5f2wwjM9Xzc
   nOf+EPbtG9DMBmADjFDc2w/r ljwvFw==`
);

// RFC 6605 §6.1 and §6.2.
const RFC6605_P256 = dnskey(
  257,
  13,
  `GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==`
);
const RFC6605_P384 = dnskey(
  257,
  14,
  `xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1 w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
   /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40`
);

describe('keyTag', () => {
  test('RFC examples', () => {
    expect(keyTag(RFC4034_KEY)).toBe(60485);
    expect(keyTag(RFC6605_P256)).toBe(55648);
    expect(keyTag(RFC6605_P384)).toBe(10771);
  });

  test('recorded root and zone keys', () => {
    const tags = (name: string): number[] =>
      fixture(name)
        .answers.filter((r) => r.type === TYPE.DNSKEY)
        .map((r) => keyTag(r.rdata))
        .sort((a, b) => a - b);
    // Root KSK-2017 (20326) and KSK-2024 (38696), as published by IANA.
    expect(tags('root-dnskey')).toEqual([8763, 20326, 38696]);
    expect(tags('com-dnskey')).toEqual([19718, 65344]);
    expect(tags('mattcorallo-dnskey')).toEqual([9033, 42032]);
    expect(tags('satsto-me-dnskey')).toEqual([31528, 45710]);
  });

  test('RSA/MD5 uses the modulus tail', () => {
    expect(keyTag(fromHex('01000301' + '03010001' + 'aabbccdd'))).toBe(0xbbcc);
    expect(() => keyTag(new Uint8Array(3))).toThrow(DecodeError);
  });
});

describe('DS digests', () => {
  test('RFC 4034 §5.4: SHA-1', () => {
    const ds = dsFor('dskey.example.com.', RFC4034_KEY, 1);
    expect(formatDs(ds)).toBe('60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118');
  });

  test('RFC 4509 §2.3: SHA-256', () => {
    expect(formatDs(dsFor('dskey.example.com.', RFC4034_KEY))).toBe(
      '60485 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A'
    );
  });

  test('RFC 6605 §6: P-256 with SHA-256, P-384 with SHA-384', () => {
    expect(toHex(dsDigest('example.net.', RFC6605_P256, 2)!)).toBe(
      'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17'
    );
    expect(formatDs(dsFor('example.net.', RFC6605_P384, 4))).toBe(
      '10771 14 4 72D7B62976CE06438E9C0BF319013CF801F09ECC84B8D7E9495F27E305C6A9B0563A9B5F4D288405C3008A946DF983D6'
    );
  });

  test('owner name is canonicalised', () => {
    expect(dsDigest('DSKEY.Example.COM', RFC4034_KEY, 2)).toEqual(
      dsDigest('dskey.example.com.', RFC4034_KEY, 2)
    );
  });

  test('unsupported digest types', () => {
    expect(dsDigest('example.net.', RFC6605_P256, 3)).toBeUndefined();
    expect(() => dsFor('example.net.', RFC6605_P256, 6)).toThrow(DecodeError);
    expect(
      dsMatchesKey(
        { keyTag: 55648, algorithm: 13, digestType: 3, digest: new Uint8Array(32) },
        'example.net.',
        RFC6605_P256
      )
    ).toBeUndefined();
  });

  test('root trust anchors (IANA root-anchors.xml)', () => {
    const keys = fixture('root-dnskey').answers.filter((r) => r.type === TYPE.DNSKEY);
    const ksk = (tag: number): ResourceRecord => keys.find((r) => keyTag(r.rdata) === tag)!;
    expect(formatDs(dsFor('.', ksk(20326).rdata))).toBe(
      '20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D'
    );
    expect(formatDs(dsFor('.', ksk(38696).rdata))).toBe(
      '38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16'
    );
  });

  test('recorded DS sets: one DS per zone matches a published key', () => {
    for (const [zone, dsFile, keyFile, matchingTag, strayTag] of [
      ['mattcorallo.com.', 'mattcorallo-ds', 'mattcorallo-dnskey', 9033, 34397],
      ['satsto.me.', 'satsto-me-ds', 'satsto-me-dnskey', 45710, 30740]
    ] as const) {
      const keys = fixture(keyFile).answers.filter((r) => r.type === TYPE.DNSKEY);
      const dsSet = fixture(dsFile)
        .answers.filter((r) => r.type === TYPE.DS)
        .map((r) => data(r, 'DS'));
      const matched = dsSet.filter((ds) => keys.some((k) => dsMatchesKey(ds, zone, k.rdata)));
      expect(matched.map((d) => d.keyTag)).toEqual([matchingTag]);
      // Both zones also publish a DS for an algorithm-14 key their DNSKEY set doesn't contain.
      const stray = dsSet.find((d) => d.keyTag === strayTag)!;
      expect(stray.algorithm).toBe(14);
      expect(keys.map((k) => dsMatchesKey(stray, zone, k.rdata))).toEqual([false, false]);
    }
  });

  test('a DS for another key does not match', () => {
    const ds = dsFor('example.net.', RFC6605_P256);
    expect(dsMatchesKey(ds, 'example.net.', RFC6605_P256)).toBe(true);
    expect(dsMatchesKey(ds, 'example.org.', RFC6605_P256)).toBe(false);
    expect(dsMatchesKey(ds, 'example.net.', RFC6605_P384)).toBe(false);
    expect(dsMatchesKey({ ...ds, keyTag: 1 }, 'example.net.', RFC6605_P256)).toBe(false);
  });
});

describe('algorithms and BIP 353 rules', () => {
  test('names', () => {
    expect(algorithmName(13)).toBe('ECDSAP256SHA256');
    expect(algorithmName(8)).toBe('RSASHA256');
    expect(algorithmName(99)).toBe('algorithm 99');
    expect(digestTypeName(2)).toBe('SHA-256');
    expect(digestTypeName(9)).toBe('digest type 9');
  });

  test('RSA key sizes', () => {
    const root = fixture('root-dnskey').answers.filter((r) => r.type === TYPE.DNSKEY);
    for (const k of root) expect(rsaKeyBits(data(k, 'DNSKEY').publicKey)).toBe(2048);
    // The RFC 4034 example key: 1-byte exponent (3), then a 1024-bit modulus.
    expect(rsaKeyBits(RFC4034_KEY.subarray(4))).toBe(1024);
    // 3-byte exponent length form, modulus with leading zero byte and a 0x01 top byte.
    expect(rsaKeyBits(fromHex('000003' + '010001' + '0001' + 'ff'.repeat(127)))).toBe(1017);
    expect(rsaKeyBits(fromHex('03010001'))).toBeUndefined();
    expect(rsaKeyBits(new Uint8Array(0))).toBeUndefined();
    expect(rsaKeyBits(fromHex('00'))).toBeUndefined();
  });

  test('isBannedByBip353', () => {
    expect(isBannedByBip353(5)).toBe(true);
    expect(isBannedByBip353(7, 2048)).toBe(true);
    expect(isBannedByBip353(8, 2048)).toBe(false);
    expect(isBannedByBip353(8, 1024)).toBe(false);
    expect(isBannedByBip353(8, 1023)).toBe(true);
    expect(isBannedByBip353(10, 512)).toBe(true);
    expect(isBannedByBip353(13)).toBe(false);
    expect(isBannedByBip353(13, 256)).toBe(false);
    expect(isBannedByBip353(15)).toBe(false);
  });
});

describe('RRSIG times', () => {
  test('serialCompare (RFC 1982)', () => {
    expect(serialCompare(1, 2)).toBe(-1);
    expect(serialCompare(2, 1)).toBe(1);
    expect(serialCompare(7, 7)).toBe(0);
    expect(serialCompare(0xffffffff, 0)).toBe(-1);
    expect(serialCompare(0, 0x80000000)).toBeUndefined();
    expect(serialCompare(0, 0x7fffffff)).toBe(-1);
  });

  test('serialToUnix picks the moment nearest now, across the 2106 wrap', () => {
    const now = rrsigTime('20261210000000');
    expect(serialToUnix(rrsigTime('20261221000000'), now)).toBe(rrsigTime('20261221000000'));
    expect(serialToUnix(rrsigTime('20100909100439'), now)).toBe(rrsigTime('20100909100439'));
    const late = 2 ** 32 - 100;
    expect(serialToUnix(50, late)).toBe(2 ** 32 + 50);
    expect(serialToUnix(2 ** 32 - 200, late)).toBe(2 ** 32 - 200);
  });

  test('signatureWindow', () => {
    const inception = rrsigTime('20100812100439');
    const expiration = rrsigTime('20100909100439');
    const at = (s: string): string =>
      signatureWindow({ inception, expiration }, rrsigTime(s)).status;
    expect(at('20100820000000')).toBe('valid');
    expect(at('20100812100439')).toBe('valid');
    expect(at('20100909100439')).toBe('valid');
    expect(at('20100909100440')).toBe('expired');
    expect(at('20261210000000')).toBe('expired');
    expect(at('20100801000000')).toBe('not-yet-valid');
    expect(
      signatureWindow({ inception: expiration, expiration: inception }, rrsigTime('20100820000000'))
        .status
    ).toBe('ends-before-start');
    expect(signatureWindow({ inception, expiration }, rrsigTime('20100820000000'))).toEqual({
      status: 'valid',
      inception,
      expiration
    });
  });

  test('recorded signature dates', () => {
    const m = fixture('matt-txt');
    const sig = data(
      m.answers.find((r) => r.type === TYPE.RRSIG)!,
      'RRSIG'
    );
    const w = signatureWindow(sig, rrsigTime('20261210000000'));
    expect(w.status).toBe('valid');
    expect(new Date(w.expiration * 1000).getUTCFullYear()).toBe(2026);
  });
});

describe('signedData', () => {
  /** RFC 6605 example RRSIG over `www.example.net. 3600 IN A 192.0.2.1`. */
  function rfc6605(alg: 13 | 14): { rrsig: ResourceRecord; a: ResourceRecord } {
    const [exp, inc, tag, sig] =
      alg === 13
        ? [
            '20100909100439',
            '20100812100439',
            55648,
            `qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA
             yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==`
          ]
        : [
            '20100909102025',
            '20100812102025',
            10771,
            `/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP
             95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz
             WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm`
          ];
    const rdata = concat(
      u16(TYPE.A),
      Uint8Array.of(alg, 3),
      u32(3600),
      u32(rrsigTime(exp)),
      u32(rrsigTime(inc)),
      u16(tag),
      nameToWire('example.net.'),
      b64(sig)
    );
    const [a, rrsig] = records(
      ['www.example.net.', TYPE.A, 3600, Uint8Array.of(192, 0, 2, 1)],
      ['www.example.net.', TYPE.RRSIG, 3600, rdata]
    );
    return { rrsig: rrsig!, a: a! };
  }

  test('RFC 6605 §6.1 P-256 signature verifies', () => {
    const { rrsig, a } = rfc6605(13);
    const [key] = records(['example.net.', TYPE.DNSKEY, 3600, RFC6605_P256]);
    expect(verifyEcdsa(rrsig, [a], key!)).toBe(true);
    const [other] = records(['www.example.net.', TYPE.A, 3600, Uint8Array.of(192, 0, 2, 2)]);
    expect(verifyEcdsa(rrsig, [other!], key!)).toBe(false);
  });

  test('RFC 6605 §6.2 P-384 signature verifies', () => {
    const { rrsig, a } = rfc6605(14);
    const [key] = records(['example.net.', TYPE.DNSKEY, 3600, RFC6605_P384]);
    expect(verifyEcdsa(rrsig, [a], key!)).toBe(true);
  });

  test('owner case, TTL, order and duplicates do not change the signed bytes', () => {
    const { rrsig, a } = rfc6605(13);
    const [upper] = records(['WWW.Example.NET.', TYPE.A, 60, Uint8Array.of(192, 0, 2, 1)]);
    expect(signedData(rrsig, [upper!])).toEqual(signedData(rrsig, [a]));
    expect(signedData(rrsig, [a, a])).toEqual(signedData(rrsig, [a]));
  });

  test('recorded: two-TXT BIP 353 set signed by the mattcorallo.com ZSK', () => {
    const m = fixture('matt-txt');
    const keys = fixture('mattcorallo-dnskey').answers.filter((r) => r.type === TYPE.DNSKEY);
    const txt = m.answers.filter((r) => r.type === TYPE.TXT);
    const sig = m.answers.find((r) => r.data.type === 'RRSIG' && r.data.algorithm === 13)!;
    const zsk = keys.find((k) => keyTag(k.rdata) === data(sig, 'RRSIG').keyTag)!;
    expect(verifyEcdsa(sig, txt, zsk)).toBe(true);
    expect(verifyEcdsa(sig, [...txt].reverse(), zsk)).toBe(true);
    expect(verifyEcdsa(sig, txt.slice(0, 1), zsk)).toBe(false);
  });

  test('recorded: DNSKEY sets signed by their KSKs', () => {
    for (const name of ['mattcorallo-dnskey', 'satsto-me-dnskey', 'com-dnskey']) {
      const m = fixture(name);
      const keys = m.answers.filter((r) => r.type === TYPE.DNSKEY);
      const sig = m.answers.find((r) => r.type === TYPE.RRSIG)!;
      const ksk = keys.find((k) => keyTag(k.rdata) === data(sig, 'RRSIG').keyTag)!;
      expect(data(ksk, 'DNSKEY').sep).toBe(true);
      expect(verifyEcdsa(sig, keys, ksk)).toBe(true);
    }
  });

  test('recorded: .com NSEC3 and SOA signatures (compressed owners in the answer)', () => {
    const m = fixture('github-ds');
    const zsk = fixture('com-dnskey').answers.find(
      (r) => r.type === TYPE.DNSKEY && keyTag(r.rdata) === 65344
    )!;
    const auth = m.authority;
    let checked = 0;
    for (let i = 0; i < auth.length; i++) {
      const sig = auth[i]!;
      if (sig.data.type !== 'RRSIG') continue;
      const covered = sig.data.typeCovered;
      const set = auth.filter((r) => r.type === covered && r.name === auth[i - 1]!.name);
      expect(verifyEcdsa(sig, set, zsk)).toBe(true);
      checked++;
    }
    expect(checked).toBe(3);
  });

  test('wildcard: owner replaced by * plus the signed labels', () => {
    const rdata = concat(
      u16(TYPE.TXT),
      Uint8Array.of(13, 2),
      u32(300),
      u32(2),
      u32(1),
      u16(1),
      nameToWire('example.com.'),
      new Uint8Array(64)
    );
    const [txt, sig] = records(
      [
        'alice.user._bitcoin-payment.Example.com.',
        TYPE.TXT,
        300,
        concat(Uint8Array.of(3), utf8('abc'))
      ],
      ['alice.user._bitcoin-payment.example.com.', TYPE.RRSIG, 300, rdata]
    );
    expect(isWildcardExpansion(txt!.name, 2)).toBe(true);
    expect(isWildcardExpansion(txt!.name, 5)).toBe(false);
    expect(isWildcardExpansion('*.example.com.', 2)).toBe(false);
    const bytes = signedData(sig!, [txt!]);
    const owner = nameToWire('*.example.com.');
    expect(bytes.subarray(18 + 13, 18 + 13 + owner.length)).toEqual(owner);
    expect(bytes.length).toBe(18 + 13 + owner.length + 10 + 4);
  });

  test('rejects an RRSIG with more labels than its owner', () => {
    const rdata = concat(
      u16(TYPE.A),
      Uint8Array.of(13, 4),
      u32(300),
      u32(2),
      u32(1),
      u16(1),
      nameToWire('example.com.'),
      new Uint8Array(64)
    );
    const [a, sig] = records(
      ['www.example.com.', TYPE.A, 300, Uint8Array.of(192, 0, 2, 1)],
      ['www.example.com.', TYPE.RRSIG, 300, rdata]
    );
    expect(() => signedData(sig!, [a!])).toThrow(DecodeError);
    expect(() => signedData(a!, [a!])).toThrow(DecodeError);
    expect(() => signedData(sig!, [])).toThrow(DecodeError);
  });
});
